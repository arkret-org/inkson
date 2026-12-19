//! 6.1 / 6.3 — recovery client orchestration.
//!
//! Pure request builders (unit-tested) + thin async wrappers over
//! [`crate::transport::TransportClient`] that drive the REC-1 recovery flow:
//!
//! - 6.1: fetch + parse the active recovery policy.
//! - 6.3: open a recovery session and sign + submit a `recovery_unlock` proof.
//!
//! Recovery completion is a durable protocol operation and is deliberately not
//! exposed here as a direct HTTP side effect.

use arkret_models_crypto::{
    GenericRecoveryTranscript, RecoveryBackupHpkeSuite, RecoveryPolicy, RecoveryPolicyStatusView,
    RecoveryPolicySummary, RecoveryProofKind, RecoverySignatureAlgorithm,
    RecoveryTranscriptProofBody, RecoveryUnlockProofBody, RecoveryUnlockProofBodyWithSignature,
    RecoveryUnlockProofKind,
};
use arkret_sdk::{DidUrl, PolicyId, TrustDomainId};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::Signer as _;
use serde_json::Value;

use crate::transport::TransportClient;

static POLICY_PUBLICATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn endpoint_policy_core(
    policy: &RecoveryPolicy,
) -> anyhow::Result<arkret_wire::EndpointRecoveryPolicyCore> {
    use arkret_wire::EndpointCustodyMode;
    let core = arkret_wire::EndpointRecoveryPolicyCore {
        policy_revision: policy.policy_revision,
        policy_digest: arkret_wire::Hash::new(arkret_sdk::canonical::canonical_sha256(policy)?)?,
        custody_mode: if policy.methods.iter().any(|method| {
            matches!(
                method,
                arkret_sdk::RecoveryMethod::TrustedRecoveryService { .. }
            )
        }) {
            EndpointCustodyMode::EnterpriseCustodial
        } else {
            EndpointCustodyMode::SelfCustodial
        },
        methods: policy.methods.clone(),
        cooldown_ms: policy.cooldown_ms.unwrap_or_default(),
        not_before: policy.not_before.unwrap_or(policy.issued_at),
        expires_at: policy.expires_at,
    };
    core.validate_shape()?;
    Ok(core)
}

/// Return the accepted policy from the already-validated transport DTO.
pub fn active_recovery_policy(outcome: &RecoveryPolicyStatusView) -> Option<RecoveryPolicySummary> {
    outcome
        .active_policy
        .as_ref()
        .filter(|policy| policy.policy_revision > 0)
        .cloned()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstBackupGateStatus {
    Satisfied,
    Blocked(FirstBackupGateBlockReason),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstBackupGateBlockReason {
    NoAcceptedPrincipalControlCommit,
    NoActiveRecoveryPolicy,
}

pub fn first_backup_gate_status(
    accepted_principal_control_commit: bool,
    recovery_policy_outcome: &RecoveryPolicyStatusView,
) -> FirstBackupGateStatus {
    if !accepted_principal_control_commit {
        return FirstBackupGateStatus::Blocked(
            FirstBackupGateBlockReason::NoAcceptedPrincipalControlCommit,
        );
    }
    let Some(policy) = active_recovery_policy(recovery_policy_outcome) else {
        return FirstBackupGateStatus::Blocked(FirstBackupGateBlockReason::NoActiveRecoveryPolicy);
    };
    let _ = policy;
    FirstBackupGateStatus::Satisfied
}

pub async fn verify_recovery_material_evidence(
    api: &TransportClient,
    evidence: &crate::state::RecoveryMaterialEvidence,
) -> anyhow::Result<()> {
    verify_recovery_authority_evidence(api, evidence).await?;
    let policy = api.get_recovery_policy().await?;
    match first_backup_gate_status(true, &policy) {
        FirstBackupGateStatus::Satisfied => Ok(()),
        FirstBackupGateStatus::Blocked(reason) => {
            anyhow::bail!("durable recovery-material evidence is incomplete: {reason:?}")
        }
    }
}

pub async fn verify_recovery_authority_evidence(
    api: &TransportClient,
    evidence: &crate::state::RecoveryMaterialEvidence,
) -> anyhow::Result<()> {
    evidence.pcr_genesis_unit.validate_ordered_envelopes()?;
    if arkret_sdk::project_did_to_core_id(&evidence.principal_did)?
        != evidence.account_id.principal_id
        || evidence.pcr_genesis_unit.create().actor_id
            != arkret_sdk::ActorId::account(evidence.account_id.clone())
        || evidence.pcr_genesis_unit.create().require_realm_id()?
            != evidence.principal_control_realm_id
        || evidence
            .pcr_genesis_unit
            .founding_authorize()
            .require_realm_id()?
            != evidence.principal_control_realm_id
    {
        anyhow::bail!("durable recovery-material evidence has mixed PCR scope");
    }
    let create = evidence.pcr_genesis_unit.create();
    let authorize = evidence.pcr_genesis_unit.founding_authorize();
    let create_digest = arkret_sdk::Hash::new(
        create.event_digest_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?,
    )?;
    let authorize_digest = arkret_sdk::Hash::new(
        authorize.event_digest_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?,
    )?;
    validate_pcr_genesis_coordinates(
        &evidence.principal_control_realm_id,
        &create.event_id,
        &authorize.event_id,
        &evidence.pcr_genesis_commits,
    )?;
    let [create_ref, authorize_ref] = &evidence.pcr_genesis_commits;

    let http = api.sdk_http_client()?;
    let resolved_create = http.committed_event_get(&create_ref.event_id).await?;
    let resolved_authorize = http.committed_event_get(&authorize_ref.event_id).await?;
    if !create_ref.matches(&resolved_create)
        || !authorize_ref.matches(&resolved_authorize)
        || resolved_authorize
            .commit()
            .validate_successor_of(resolved_create.commit())
            .is_err()
        || !resolved_create.reducer_input().is_some_and(|event| {
            accepted_event_matches_genesis_basis(event, create, &create_digest)
        })
        || !resolved_authorize.reducer_input().is_some_and(|event| {
            accepted_event_matches_genesis_basis(event, authorize, &authorize_digest)
        })
    {
        anyhow::bail!("server no longer resolves the exact committed PCR genesis unit");
    }
    Ok(())
}

fn validate_pcr_genesis_coordinates(
    principal_control_realm_id: &arkret_sdk::RealmId,
    create_event_id: &arkret_sdk::EventId,
    authorize_event_id: &arkret_sdk::EventId,
    commits: &[arkret_wire::CommittedEventRef; 2],
) -> anyhow::Result<()> {
    let [create_ref, authorize_ref] = commits;
    let expected_stream = arkret_sdk::StreamRef::Realm {
        realm_id: principal_control_realm_id.clone(),
    };
    if &create_ref.event_id != create_event_id
        || &authorize_ref.event_id != authorize_event_id
        || create_ref.stream_ref != expected_stream
        || authorize_ref.stream_ref != expected_stream
        || create_ref.stream_position != 0
        || authorize_ref.stream_position != 1
        || create_ref.commit_id == authorize_ref.commit_id
    {
        anyhow::bail!("durable PCR genesis coordinates do not name the exact ordered unit");
    }
    Ok(())
}

/// The frozen PCR genesis unit contains producer-authored Events. Resolution
/// returns the accepted producer envelope. Compare its canonical digest and
/// producer-authored fields byte-for-byte; receiver-local admission metadata
/// never becomes part of the Event.
fn accepted_event_matches_genesis_basis(
    accepted: &arkret_sdk::Event,
    authored: &arkret_sdk::Event,
    expected_digest: &arkret_sdk::Hash,
) -> bool {
    let digest_suite = arkret_sdk::DigestSuite::Sha256;
    accepted
        .event_digest_with_digest_suite(digest_suite)
        .ok()
        .and_then(|digest| arkret_sdk::Hash::new(digest).ok())
        .as_ref()
        == Some(expected_digest)
        && crate::event_submit::accepted_event_preserves_authored_envelope(
            accepted,
            authored,
            digest_suite,
        )
        .unwrap_or(false)
}

/// 6.1 — fetch + parse the active recovery policy.
pub async fn fetch_active_recovery_policy(
    api: &TransportClient,
) -> anyhow::Result<Option<RecoveryPolicySummary>> {
    let response = api.get_recovery_policy().await?;
    Ok(active_recovery_policy(&response))
}

pub fn build_signed_genesis_recovery_policy_for_session_device(
    principal_did: &arkret_sdk::Did,
    account_id: &arkret_sdk::AccountId,
    trust_domain: &str,
    device_id: &arkret_sdk::DeviceId,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
) -> anyhow::Result<Value> {
    if let Some(signer) = crate::event_signer::active_signer() {
        if signer.device_id() != Some(device_id.as_str()) {
            anyhow::bail!("active signer is not bound to current session device `{device_id}`");
        }
        let verification_method = format!("{principal_did}#{device_id}");
        return build_signed_genesis_recovery_policy_with_raw_signer(
            principal_did,
            account_id,
            trust_domain,
            key_material,
            &verification_method,
            None,
            |bytes| signer.sign_raw(bytes),
        );
    }

    let signer = default_principal_scoped_recovery_policy_signer(principal_did, device_id)?;
    build_signed_genesis_recovery_policy_with_signer(
        principal_did,
        account_id,
        trust_domain,
        key_material,
        &signer,
    )
}

fn default_principal_scoped_recovery_policy_signer(
    principal_did: &arkret_sdk::Did,
    device_id: &arkret_sdk::DeviceId,
) -> anyhow::Result<crate::event_signer::InksonEventSigner> {
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let material = crate::secure_key_store::ensure_signing_seed(store.as_ref())
        .map_err(|err| anyhow::anyhow!("ensure recovery policy signing seed failed: {err}"))?;
    Ok(
        crate::event_signer::build_ed25519_signer_with_verification_method(
            material.seed,
            principal_did.as_str(),
            format!("{principal_did}#{device_id}"),
        ),
    )
}

fn build_signed_genesis_recovery_policy_with_signer(
    principal_did: &arkret_sdk::Did,
    account_id: &arkret_sdk::AccountId,
    trust_domain: &str,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    signer: &crate::event_signer::InksonEventSigner,
) -> anyhow::Result<Value> {
    let verification_method =
        principal_scoped_recovery_policy_verification_method(principal_did, signer)?;
    build_signed_genesis_recovery_policy_with_raw_signer(
        principal_did,
        account_id,
        trust_domain,
        key_material,
        verification_method,
        None,
        |bytes| signer.sign_raw(bytes),
    )
}

pub(crate) fn founding_recovery_policy(
    principal: &arkret_sdk::Did,
    account: &arkret_sdk::AccountId,
    trust_domain: &str,
    device: &arkret_sdk::DeviceId,
    keys: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    signer: &crate::event_signer::InksonEventSigner,
    at: arkret_canonical::Timestamp,
) -> anyhow::Result<RecoveryPolicy> {
    let method = format!("{principal}#{device}");
    let value = build_signed_genesis_recovery_policy_with_raw_signer(
        principal,
        account,
        trust_domain,
        keys,
        &method,
        Some((device, at)),
        |bytes| signer.sign_raw(bytes),
    )?;
    Ok(serde_json::from_value(value)?)
}

fn build_signed_genesis_recovery_policy_with_raw_signer(
    principal_did: &arkret_sdk::Did,
    account_id: &arkret_sdk::AccountId,
    trust_domain: &str,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    verification_method: &str,
    founding: Option<(&arkret_sdk::DeviceId, arkret_canonical::Timestamp)>,
    sign_raw: impl Fn(&[u8]) -> Result<Vec<u8>, crate::event_signer::EventSignerError>,
) -> anyhow::Result<Value> {
    let trust_domain = trust_domain.trim();
    let verification_method = verification_method.trim();
    if trust_domain.is_empty() {
        anyhow::bail!("trust_domain is required");
    }
    if arkret_sdk::project_did_to_core_id(principal_did)? != account_id.principal_id {
        anyhow::bail!("recovery policy principal projection does not match account authority");
    }
    principal_scoped_recovery_policy_verification_method_id(principal_did, verification_method)?;
    // A retry must reproduce the exact policy committed by the cold root.
    // The founding Device and policy live in distinct identifier namespaces.
    let (issued_at, policy_nonce) = match founding {
        Some((device, at)) => (
            at,
            device
                .as_str()
                .strip_prefix("ak:device:")
                .ok_or_else(|| anyhow::anyhow!("malformed founding device"))?
                .to_owned(),
        ),
        None => (
            crate::clock::now_utc_millis(),
            crate::operation::uuid_v7().to_string(),
        ),
    };
    let mut typed_policy = arkret_sdk::identity_root::initial_recovery_policy_draft(
        principal_did,
        account_id,
        TrustDomainId::new(trust_domain.to_owned())?,
        key_material,
        verification_method,
        PolicyId::new(format!("ak:policy:{policy_nonce}"))?,
        issued_at,
    )?;
    let bytes = arkret_models_crypto::recovery_policy_signature_transcript_bytes(&typed_policy)?;
    let signature =
        sign_raw(&bytes).map_err(|err| anyhow::anyhow!("recovery policy sign: {err:?}"))?;
    typed_policy.signature_proof.signature =
        arkret_sdk::Base64UrlString::new(B64.encode(signature)).map_err(anyhow::Error::msg)?;
    typed_policy.validate_shape()?;
    Ok(serde_json::to_value(typed_policy)?)
}

fn principal_scoped_recovery_policy_verification_method<'a>(
    principal_did: &arkret_sdk::Did,
    signer: &'a crate::event_signer::InksonEventSigner,
) -> anyhow::Result<&'a str> {
    let verification_method = signer.verification_method().trim();
    principal_scoped_recovery_policy_verification_method_id(principal_did, verification_method)?;
    Ok(verification_method)
}

fn principal_scoped_recovery_policy_verification_method_id(
    principal_did: &arkret_sdk::Did,
    verification_method: &str,
) -> anyhow::Result<()> {
    if verification_method
        .strip_prefix(principal_did.as_str())
        .and_then(|rest| rest.strip_prefix('#'))
        .is_some_and(|fragment| !fragment.trim().is_empty())
    {
        return Ok(());
    }
    anyhow::bail!(
        "active signer verification_method `{}` is not scoped to principal_id `{}`; recovery policy requires a current accepted device signing key such as `{}`",
        verification_method,
        principal_did,
        format_args!("{principal_did}#<device_id>"),
    )
}

pub async fn ensure_active_recovery_policy(
    api: &TransportClient,
    principal_did: &arkret_sdk::Did,
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    principal_control_realm_id: &arkret_sdk::RealmId,
    accepted_pcr_genesis_unit: &arkret_wire::PcrGenesisUnit,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
) -> anyhow::Result<RecoveryPolicySummary> {
    let principal_core_id = arkret_sdk::project_did_to_core_id(principal_did)?;
    if principal_core_id != account_id.principal_id {
        anyhow::bail!("recovery policy principal projection does not match account authority");
    }
    // Serialize the read/issue/send sequence so a second setup attempt
    // cannot replace an in-flight approval with another Event.
    let _publication = POLICY_PUBLICATION.lock().await;
    let pending_key = format!(
        "recovery-policy.{}",
        arkret_sdk::canonical::canonical_sha256(account_id)?
    );
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let pending = store.get_secret(&pending_key)?;
    if let Some(policy) = fetch_active_recovery_policy(api).await? {
        validate_active_policy_key_material(&policy, account_id, key_material)?;
        if pending.is_some() {
            store.delete_secret_durable(&pending_key).await?;
        }
        return Ok(policy);
    }
    let context = api.context();
    let holder = context
        .dpop
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("recovery policy requires a DPoP holder"))?;
    let grant_binding = arkret_sdk::canonical::canonical_sha256(&(
        api.base_url().as_str(),
        &context.credential,
        holder.jkt(),
        device_id,
    ))?;
    let original = accepted_pcr_genesis_unit.founding_authorize();
    let payload: arkret_sdk::DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&original.payload)?)?;
    let cert = payload
        .account_generation_cert
        .ok_or_else(|| anyhow::anyhow!("founding account certificate unavailable"))?;
    anyhow::ensure!(
        cert.account_id == *account_id && cert.anchor_device_id == *device_id,
        "recovery policy publication requires the registered founding device"
    );
    let submission = if let Some(saved) = pending {
        let (original, submission): (String, arkret_wire::EventAdmissionSubmission) =
            serde_json::from_str(&saved)?;
        anyhow::ensure!(
            original == grant_binding
                && submission.event.require_realm_id()? == *principal_control_realm_id,
            "pending recovery publication requires its original grant, holder and Realm"
        );
        let pending_payload: arkret_sdk::RecoveryPolicySetPayload =
            serde_json::from_value(serde_json::to_value(&submission.event.payload)?)?;
        pending_payload.validate_shape()?;
        let policy = &pending_payload.value;
        anyhow::ensure!(
            &policy.account_id == account_id
                && policy.policy_revision == 1
                && policy.supersedes_id.is_none()
                && pending_payload.recovery_policy_cert.is_none()
                && endpoint_policy_core(policy)? == cert.initial_recovery_policy,
            "pending recovery policy differs from the registration commitment"
        );
        validate_recovery_key_pair(policy, key_material, arkret_canonical::Timestamp::now())?;
        submission
    } else {
        let description = api.describe().await?;
        let signer = match crate::event_signer::active_signer() {
            Some(signer) => signer,
            None => {
                default_principal_scoped_recovery_policy_signer(principal_did, device_id)?.into()
            }
        };
        anyhow::ensure!(
            signer.device_id() == Some(device_id.as_str()),
            "recovery policy publication requires the original founding device"
        );
        let policy = founding_recovery_policy(
            principal_did,
            account_id,
            description.trust_domain.as_str(),
            device_id,
            key_material,
            &signer,
            cert.issued_at,
        )?;
        anyhow::ensure!(
            endpoint_policy_core(&policy)? == cert.initial_recovery_policy,
            "recovery policy differs from the registration commitment"
        );
        prepare_recovery_policy(
            api,
            principal_did,
            account_id,
            principal_control_realm_id,
            arkret_sdk::RecoveryPolicySetPayload {
                policy_id: policy.policy_id.clone(),
                value: policy,
                recovery_policy_cert: None,
            },
        )
        .await?
    };
    api.put_recovery_policy(submission, store.as_ref(), &pending_key, &grant_binding)
        .await?;

    let policy = fetch_active_recovery_policy(api)
        .await?
        .ok_or_else(|| anyhow::anyhow!("server accepted recovery policy but did not expose it"))?;
    validate_active_policy_key_material(&policy, account_id, key_material)?;
    Ok(policy)
}

async fn prepare_recovery_policy(
    api: &TransportClient,
    principal_did: &arkret_sdk::Did,
    account_id: &arkret_sdk::AccountId,
    principal_control_realm_id: &arkret_sdk::RealmId,
    recovery_payload: arkret_sdk::RecoveryPolicySetPayload,
) -> anyhow::Result<arkret_wire::EventAdmissionSubmission> {
    if arkret_sdk::project_did_to_core_id(principal_did)? != account_id.principal_id {
        anyhow::bail!("recovery policy principal projection does not match account authority");
    }
    recovery_payload.value.validate_shape()?;
    recovery_payload.validate_shape()?;
    let payload = arkret_sdk::PolicySetStatePayload {
        recovery_policy_cert: recovery_payload.recovery_policy_cert,
        policy_id: recovery_payload.policy_id.clone(),
        expected_commit_id: None,
        value: arkret_sdk::PolicySetValue::Recovery(Box::new(recovery_payload.value)),
    };
    let event = crate::operation::TypedOperationBuilder::new_for_station::<
        arkret_sdk::event_spec::PolicySet,
    >(
        principal_control_realm_id.to_string(),
        account_id.principal_id.as_str(),
        account_id.station_id.clone(),
        payload,
    )
    .build_sdk_event("inkson-recovery-policy")?;
    let submitter = api.event_submitter()?;
    let authored = submitter.author_for_direct_submission(&event).await?;
    let submission = submitter
        .prepare_initial_submissions(std::slice::from_ref(&authored))
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("recovery policy authoring produced no submission"))?;
    Ok(submission)
}

/// Publish a same-generation successor using a recovery key authorized by the
/// verified policy history. The device signs the policy and Event locally; a
/// republication after revocation also requires its independent approval.
pub async fn publish_recovery_policy_successor(
    api: &TransportClient,
    principal_did: &arkret_sdk::Did,
    device_id: &arkret_wire::DeviceId,
    principal_control_realm_id: &arkret_wire::RealmId,
    mut policy: RecoveryPolicy,
    recovery_keys: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
) -> anyhow::Result<RecoveryPolicySummary> {
    use arkret_signatures::endpoint_auth::{
        recovery_policy_certificate_input, republication_device_approval_input, sign_endpoint_input,
    };
    use arkret_wire::{
        EndpointAuthorityMethod, EndpointAuthorityProof, RecoveryPolicyCert,
        RepublicationDeviceApproval,
    };

    let _publication = POLICY_PUBLICATION.lock().await;
    let account = policy.account_id.clone();
    anyhow::ensure!(
        arkret_sdk::project_did_to_core_id(principal_did)? == account.principal_id,
        "recovery policy principal does not match the account"
    );
    let signer = crate::event_signer::active_signer()
        .ok_or_else(|| anyhow::anyhow!("an authorized local device is required"))?;
    let method = format!("{principal_did}#{device_id}");
    anyhow::ensure!(
        signer.device_id() == Some(device_id.as_str()) && signer.verification_method() == method,
        "recovery publication signer differs from session device"
    );
    policy.signature_proof.verification_method = DidUrl::new(method).map_err(anyhow::Error::msg)?;
    policy.signature_proof.signature_algorithm = RecoverySignatureAlgorithm::Ed25519;
    policy.signature_proof.signature = arkret_wire::Base64UrlString::new(
        B64.encode(
            signer
                .sign_raw(
                    &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&policy)?,
                )
                .map_err(|error| anyhow::anyhow!("policy signature: {error:?}"))?,
        ),
    )
    .map_err(anyhow::Error::msg)?;
    policy.validate_shape()?;
    let pending_key = format!(
        "recovery-policy.{}",
        arkret_sdk::canonical::canonical_sha256(&account)?
    );
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let context = api.context();
    let holder = context
        .dpop
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("recovery policy requires a DPoP holder"))?;
    let grant_binding = arkret_sdk::canonical::canonical_sha256(&(
        api.base_url().as_str(),
        &context.credential,
        holder.jkt(),
        device_id,
    ))?;
    let submission = if let Some(saved) = store.get_secret(&pending_key)? {
        let (binding, saved): (String, arkret_wire::EventAdmissionSubmission) =
            serde_json::from_str(&saved)?;
        let payload: arkret_sdk::RecoveryPolicySetPayload =
            serde_json::from_value(serde_json::to_value(&saved.event.payload)?)?;
        anyhow::ensure!(
            binding == grant_binding
                && saved.event.require_realm_id()? == *principal_control_realm_id
                && payload.value == policy
                && payload.recovery_policy_cert.is_some(),
            "another recovery publication is pending; finish its original submission first"
        );
        saved
    } else {
        let current = fetch_active_recovery_policy(api)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no accepted preceding recovery policy"))?;
        let previous = current
            .policy
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("preceding accepted policy body unavailable"))?;
        // The directory independently verifies the signed endpoint chain against
        // Garth's durable account pins before any new authority is exercised.
        let outcome = crate::transport::keys::query_keys(
            &api.sdk_http_client()?,
            &account,
            device_id.as_str(),
        )
        .await?;
        let now = crate::clock::now_utc_canonical();
        let entry = garth::endpoint_auth::verified_directory_device(
            store.as_ref(),
            &account,
            device_id,
            &outcome,
            now,
        )
        .await?;
        let generation = entry
            .bundle
            .generation_entries
            .last()
            .ok_or_else(|| anyhow::anyhow!("current generation missing"))?;
        let current_core = generation
            .policy_updates
            .last()
            .map_or(&generation.certificate.initial_recovery_policy, |update| {
                &update.policy
            });
        anyhow::ensure!(
            endpoint_policy_core(previous)? == *current_core
                && previous.account_id == account
                && policy.supersedes_id.as_ref() == Some(&previous.policy_id)
                && previous.policy_revision.checked_add(1) == Some(policy.policy_revision),
            "successor does not extend the verified accepted policy"
        );
        let next_core = endpoint_policy_core(&policy)?;
        let at = next_core.not_before;
        anyhow::ensure!(at <= now, "successor cannot be authorized in the future");
        let republication = current_core.methods.is_empty() && !next_core.methods.is_empty();
        let authority_source = if republication {
            anyhow::ensure!(
                now.duration_since(at) <= jiff::SignedDuration::from_secs(60),
                "republication approval is outside the acceptance window"
            );
            generation
                .policy_updates
                .iter()
                .rev()
                .map(|update| &update.policy)
                .chain(std::iter::once(
                    &generation.certificate.initial_recovery_policy,
                ))
                .find(|core| !core.methods.is_empty())
                .ok_or_else(|| anyhow::anyhow!("no previously accepted nonempty recovery policy"))?
        } else {
            current_core
        };
        anyhow::ensure!(
            authority_source.not_before <= at
                && authority_source
                    .expires_at
                    .is_none_or(|expires| at < expires),
            "preceding recovery policy is inactive"
        );
        let eligible: Vec<_> = authority_source
            .methods
            .iter()
            .filter_map(|method| {
                if let arkret_sdk::RecoveryMethod::RecoveryUnlock { keys } = method {
                    Some(keys)
                } else {
                    None
                }
            })
            .flatten()
            .filter(|key| {
                key.signature_algorithm == RecoverySignatureAlgorithm::Ed25519
                    && key.public_key_multibase == recovery_keys.recovery_proof_public_key_multikey
                    && key.not_before <= at
                    && at < key.expires_at
                    && key.revoked_at.is_none_or(|revoked| revoked > at)
            })
            .collect();
        let [recovery_key] = eligible.as_slice() else {
            anyhow::bail!("the supplied recovery key does not identify one authorized proof key");
        };
        let mut cert = RecoveryPolicyCert {
            account_id: account.clone(),
            device_generation: generation.certificate.device_generation,
            previous_policy_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
                current_core,
            )?)?,
            policy: next_core,
            authority_proof: EndpointAuthorityProof {
                method: EndpointAuthorityMethod::RecoveryUnlock,
                signer_kids: vec![recovery_key.verification_method.clone()],
                device_witnesses: vec![],
                recovery_service_audience: None,
                signatures: vec![],
            },
            republication_device_approval: republication.then(|| RepublicationDeviceApproval {
                approver_device_id: device_id.clone(),
                capability_path: entry.bundle.capability_certificates.clone(),
                signature: arkret_wire::Base64UrlString::new(B64.encode([0u8; 64]))
                    .expect("fixed base64url"),
            }),
        };
        if republication {
            let bytes = republication_device_approval_input(&cert)?;
            let signature = signer
                .sign_raw(&bytes)
                .map_err(|error| anyhow::anyhow!("device approval: {error:?}"))?;
            cert.republication_device_approval
                .as_mut()
                .expect("republication approval")
                .signature = arkret_wire::Base64UrlString::new(B64.encode(signature))
                .map_err(anyhow::Error::msg)?;
        }
        cert.authority_proof.signatures = vec![sign_endpoint_input(
            &recovery_policy_certificate_input(&cert)?,
            &recovery_keys.recovery_proof_seed,
        )?];
        prepare_recovery_policy(
            api,
            principal_did,
            &account,
            principal_control_realm_id,
            arkret_sdk::RecoveryPolicySetPayload {
                policy_id: policy.policy_id.clone(),
                value: policy.clone(),
                recovery_policy_cert: Some(cert),
            },
        )
        .await?
    };
    api.put_recovery_policy(submission, store.as_ref(), &pending_key, &grant_binding)
        .await?;
    let accepted = fetch_active_recovery_policy(api)
        .await?
        .ok_or_else(|| anyhow::anyhow!("accepted successor policy unavailable"))?;
    anyhow::ensure!(
        accepted.policy.as_ref() == Some(&policy),
        "accepted successor differs from the locally signed policy"
    );
    Ok(accepted)
}

/// Explicit user-initiated restoration of a revoked recovery-unlock policy.
/// A pending request is resumed with its original signed policy and certificate.
pub async fn republish_recovery_unlock_policy(
    api: &TransportClient,
    account: &crate::config::ActiveAccountContext,
    recovery_words: &str,
) -> anyhow::Result<RecoveryPolicySummary> {
    let keys = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
        recovery_words,
        "",
        0,
    )?;
    let pending_key = format!(
        "recovery-policy.{}",
        arkret_sdk::canonical::canonical_sha256(&account.authority)?
    );
    let store = crate::secure_key_store::default_secure_key_store("inkson");
    let current = fetch_active_recovery_policy(api)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no accepted recovery policy"))?;
    let previous = current
        .policy
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("accepted recovery policy body missing"))?;
    anyhow::ensure!(
        current.account_id == account.authority && previous.account_id == account.authority,
        "recovery policy belongs to a different account"
    );
    let policy = if let Some(saved) = store.get_secret(&pending_key)? {
        let (_, submission): (String, arkret_wire::EventAdmissionSubmission) =
            serde_json::from_str(&saved)?;
        let payload: arkret_sdk::RecoveryPolicySetPayload =
            serde_json::from_value(serde_json::to_value(&submission.event.payload)?)?;
        let cert = payload
            .recovery_policy_cert
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("an unrelated policy publication is pending"))?;
        let expected_signature = arkret_signatures::endpoint_auth::sign_endpoint_input(
            &arkret_signatures::endpoint_auth::recovery_policy_certificate_input(cert)?,
            &keys.recovery_proof_seed,
        )?;
        anyhow::ensure!(
            cert.republication_device_approval.is_some()
                && cert.authority_proof.signatures == [expected_signature]
                && payload.value.account_id == account.authority,
            "pending recovery publication uses different authority"
        );
        validate_recovery_key_pair(&payload.value, &keys, arkret_canonical::Timestamp::now())?;
        payload.value
    } else {
        anyhow::ensure!(
            previous.revokes_recovery(),
            "recovery policy is already enabled"
        );
        let now = crate::clock::now_utc_canonical();
        let mut policy = arkret_sdk::identity_root::initial_recovery_policy_draft(
            account.did(),
            &account.authority,
            previous.trust_domain.clone(),
            &keys,
            &format!("{}#{}", account.did(), account.device_id),
            PolicyId::new(format!("ak:policy:{}", crate::operation::uuid_v7()))?,
            now,
        )?;
        policy.policy_revision = previous
            .policy_revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("recovery policy revision exhausted"))?;
        policy.supersedes_id = Some(previous.policy_id.clone());
        policy.cooldown_ms = previous.cooldown_ms;
        policy
    };
    publish_recovery_policy_successor(
        api,
        account.did(),
        &account.device_id,
        &account.principal_control_realm_id,
        policy,
        &keys,
    )
    .await
}

fn validate_policy_key_material_at(
    summary: &RecoveryPolicySummary,
    account_id: &arkret_sdk::AccountId,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    valid_at: arkret_canonical::Timestamp,
) -> anyhow::Result<DidUrl> {
    if summary.account_id != *account_id {
        anyhow::bail!("active recovery policy account does not match requested account");
    }
    summary.validate_shape()?;
    let policy = summary.policy.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "active recovery policy omitted its signed key configuration; refusing to pair it with supplied recovery material"
        )
    })?;
    policy.validate_shape()?;
    if policy.policy_id != summary.policy_id
        || policy.account_id != summary.account_id
        || policy.policy_revision != summary.policy_revision
        || policy.trust_domain != summary.trust_domain
        || policy.supersedes_id != summary.supersedes_id
        || policy.issued_at != summary.issued_at
        || policy.expires_at != summary.expires_at
        || policy.methods != summary.methods
    {
        anyhow::bail!("active recovery policy summary does not match its signed policy body");
    }
    validate_recovery_key_pair(policy, key_material, valid_at)
}

fn validate_recovery_key_pair(
    policy: &RecoveryPolicy,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
    valid_at: arkret_canonical::Timestamp,
) -> anyhow::Result<DidUrl> {
    if policy
        .not_before
        .is_some_and(|not_before| valid_at < not_before)
        || policy
            .expires_at
            .is_some_and(|expires_at| valid_at >= expires_at)
    {
        anyhow::bail!("active recovery policy is outside its validity interval");
    }

    let matches = policy
        .methods
        .iter()
        .filter_map(|method| match method {
            arkret_sdk::RecoveryMethod::RecoveryUnlock { keys } => Some(keys.as_slice()),
            _ => None,
        })
        .flatten()
        .filter(|entry| {
            entry.revoked_at.is_none()
                && entry.not_before <= valid_at
                && entry.expires_at > valid_at
                && entry.signature_algorithm == RecoverySignatureAlgorithm::Ed25519
                && entry.backup_hpke.revoked_at.is_none()
                && entry.backup_hpke.not_before <= valid_at
                && entry.backup_hpke.expires_at > valid_at
                && entry.public_key_multibase == key_material.recovery_proof_public_key_multikey
                && entry.backup_hpke.public_key_multibase
                    == key_material.backup_hpke_public_key_multikey
                && entry
                    .backup_hpke
                    .hpke_suites
                    .contains(&RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1)
        })
        .collect::<Vec<_>>();
    let [proof_key] = matches.as_slice() else {
        anyhow::bail!(
            "supplied Recovery Key does not match one active recovery proof/backup recipient pair; use the staged recovery-key handoff workflow"
        );
    };
    Ok(proof_key.verification_method.clone())
}

fn validate_active_policy_key_material(
    summary: &RecoveryPolicySummary,
    account_id: &arkret_sdk::AccountId,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
) -> anyhow::Result<DidUrl> {
    validate_policy_key_material_at(
        summary,
        account_id,
        key_material,
        arkret_canonical::Timestamp::now(),
    )
}

fn frozen_recovery_unlock_verification_method(
    session: &arkret_sdk::RecoverySession,
    policy: &RecoveryPolicySummary,
    key_material: &arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
) -> anyhow::Result<DidUrl> {
    session.validate_shape()?;
    // A repeated create can recover the verified Session after a lost
    // submit response. Only the original mnemonic transcript may be retried.
    if session.state != arkret_sdk::RecoverySessionState::Pending
        && !(session.state == arkret_sdk::RecoverySessionState::Verified
            && session
                .proof_summary
                .as_ref()
                .is_some_and(|s| s.kind == RecoveryProofKind::RecoveryUnlock))
    {
        anyhow::bail!(
            "recovery unlock proof requires a pending session or its exact verified replay"
        );
    }
    if session.expires_at <= arkret_canonical::Timestamp::now() {
        anyhow::bail!("recovery unlock proof requires an unexpired recovery session");
    }
    if session.account_id != policy.account_id
        || session.policy_id != policy.policy_id
        || session.policy_revision != policy.policy_revision
        || session.trust_domain != policy.trust_domain
    {
        anyhow::bail!(
            "recovery session does not match the supplied frozen accepted policy/version"
        );
    }
    validate_policy_key_material_at(
        policy,
        &session.account_id,
        key_material,
        session.created_at,
    )
}

pub(crate) fn recovery_unlock_transcript(
    session: &arkret_sdk::RecoverySession,
    verification_method: DidUrl,
) -> anyhow::Result<GenericRecoveryTranscript> {
    let transcript = GenericRecoveryTranscript {
        schema: arkret_models_crypto::RECOVERY_PROOF_TRANSCRIPT_SCHEMA.to_owned(),
        kind: RecoveryProofKind::RecoveryUnlock,
        request_id: session.request_id.clone(),
        session_grant_ref: session.session_grant_ref.clone(),
        session_grant_cnf_jkt: session.session_grant_cnf_jkt.clone(),
        account_id: session.account_id.clone(),
        requesting_device_id: session.requesting_device_id.clone(),
        requesting_device_public_key_did: session.requesting_device_public_key_did.clone(),
        trust_domain: session.trust_domain.clone(),
        policy_id: session.policy_id.clone(),
        policy_revision: session.policy_revision,
        recovery_session_id: session.recovery_session_id.clone(),
        identity_model: session.identity_model,
        model_generation_ref: session.current_device_generation_ref,
        publication_authority_context_digest: session.publication_authority_context_digest.clone(),
        challenge: session.challenge.clone(),
        expires_at: session.expires_at,
        created_at: session.created_at,
        proof_body: RecoveryTranscriptProofBody::RecoveryUnlock(RecoveryUnlockProofBody {
            kind: RecoveryUnlockProofKind::RecoveryUnlock,
            challenge: session.challenge.clone(),
            verification_method,
            signature_algorithm: RecoverySignatureAlgorithm::Ed25519,
        }),
    };
    transcript.validate_shape()?;
    Ok(transcript)
}

pub fn build_recovery_unlock_proof_from_words(
    session: &arkret_sdk::RecoverySession,
    policy: &RecoveryPolicySummary,
    recovery_words: &str,
) -> anyhow::Result<arkret_sdk::RecoverySessionProof> {
    let normalized = crate::recovery_crypto::normalize_recovery_key_input(recovery_words)
        .ok_or_else(|| anyhow::anyhow!("Recovery Key must contain exactly 24 valid words"))?;
    let key_material = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
        &normalized,
        "",
        0,
    )?;
    let verification_method =
        frozen_recovery_unlock_verification_method(session, policy, &key_material)?;
    let transcript = recovery_unlock_transcript(session, verification_method.clone())?;
    let transcript_bytes = arkret_sdk::canonical::canonical_json_bytes(&transcript)?;
    if let Some(summary) = &session.proof_summary {
        anyhow::ensure!(
            summary.proof_digest.as_str()
                == arkret_sdk::canonical::sha256_digest(&transcript_bytes),
            "verified session does not match the original recovery proof"
        );
    }
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&key_material.recovery_proof_seed);
    let signature = signing_key.sign(&transcript_bytes);
    Ok(arkret_sdk::RecoverySessionProof::RecoveryUnlock(
        RecoveryUnlockProofBodyWithSignature {
            kind: RecoveryUnlockProofKind::RecoveryUnlock,
            challenge: session.challenge.clone(),
            verification_method,
            signature_algorithm: RecoverySignatureAlgorithm::Ed25519,
            signature: arkret_sdk::Base64UrlString::new(arkret_sdk::canonical::base64url_encode(
                signature.to_bytes(),
            ))
            .map_err(anyhow::Error::msg)?,
        },
    ))
}

pub async fn ensure_recovery_policy(
    api: &TransportClient,
    principal_did: &arkret_sdk::Did,
    account_id: &arkret_sdk::AccountId,
    device_id: &arkret_sdk::DeviceId,
    principal_control_realm_id: &arkret_sdk::RealmId,
    accepted_pcr_genesis_unit: &arkret_wire::PcrGenesisUnit,
    recovery_key: &str,
) -> anyhow::Result<RecoveryPolicySummary> {
    let key_material = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
        recovery_key,
        "",
        0,
    )?;
    ensure_active_recovery_policy(
        api,
        principal_did,
        account_id,
        device_id,
        principal_control_realm_id,
        accepted_pcr_genesis_unit,
        &key_material,
    )
    .await
}

#[cfg(test)]
pub(crate) use tests::verified_recovery_fixture;

#[cfg(test)]
mod tests {
    use ed25519_dalek::Verifier as _;

    use super::*;

    fn committed_ref(
        event_id: &str,
        commit_seed: u8,
        realm_id: &arkret_sdk::RealmId,
        stream_position: u64,
    ) -> arkret_wire::CommittedEventRef {
        arkret_wire::CommittedEventRef {
            event_id: arkret_sdk::EventId::new(event_id).unwrap(),
            commit_id: arkret_sdk::StreamCommitId::from_digest([commit_seed; 32]),
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
            stream_position,
        }
    }

    fn recovery_unlock_fixture() -> (
        String,
        arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
        RecoveryPolicySummary,
        arkret_sdk::RecoverySession,
    ) {
        let (words, key, policy, session, _) = verified_recovery_fixture();
        (words, key, policy, session)
    }

    pub(crate) fn verified_recovery_fixture() -> (
        String,
        arkret_sdk::identity_root::IdentityRecoveryKeyMaterial,
        RecoveryPolicySummary,
        arkret_sdk::RecoverySession,
        arkret_sdk::Did,
    ) {
        use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
        crate::operation::set_authoring_station_id(None);
        let holder = HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
            station_id: &arkret_sdk::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            endpoint: &url::Url::parse("https://principal.example/").unwrap(),
            root_seed: [11; 32],
            next_root_seed: [12; 32],
            device_seed: [9; 32],
            device_hpke_private_key: [13; 32],
            device_id: "ak:device:01964137-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            genesis_salt: arkret_wire::GenesisSalt::new(arkret_sdk::canonical::base64url_encode(
                [61; 32],
            ))
            .unwrap(),
            created_at: crate::clock::now_utc_canonical() - jiff::SignedDuration::from_mins(1),
        })
        .unwrap();
        let principal_did = holder.resolution.did;
        let account_id = holder.account;
        let mut prefix = holder.endpoint_auth_bundle.bundle;
        let words = crate::recovery_crypto::format_recovery_key(&[7_u8; 32]);
        let key_material =
            arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
                &words, "", 0,
            )
            .unwrap();
        let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
            [9_u8; 32],
            principal_did.as_str(),
            format!("{principal_did}#founding-device"),
        );
        let policy: RecoveryPolicy = serde_json::from_value(
            build_signed_genesis_recovery_policy_with_signer(
                &principal_did,
                &account_id,
                "ak:trust_domain:test",
                &key_material,
                &signer,
            )
            .unwrap(),
        )
        .unwrap();
        let recovery_method = policy
            .methods
            .iter()
            .find_map(|method| match method {
                arkret_sdk::RecoveryMethod::RecoveryUnlock { keys } => {
                    Some(keys[0].verification_method.clone())
                }
                _ => None,
            })
            .unwrap();
        let summary = RecoveryPolicySummary {
            policy_id: policy.policy_id.clone(),
            account_id: account_id.clone(),
            policy_revision: policy.policy_revision,
            acceptance_basis_ref: arkret_sdk::StreamCommitId::from_digest([6; 32]),
            recovery_policy_ref: Some(arkret_sdk::RecoveryPolicyRef {
                policy_id: policy.policy_id.clone(),
                policy_revision: policy.policy_revision,
            }),
            trust_domain: policy.trust_domain.clone(),
            supersedes_id: policy.supersedes_id.clone(),
            issued_at: policy.issued_at,
            expires_at: policy.expires_at,
            accepted_at: Some(policy.issued_at),
            methods: policy.methods.clone(),
            policy: Some(policy.clone()),
        };
        let realm_id = arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [7; 32],
        ));
        let commit_id = arkret_sdk::StreamCommitId::from_digest([8; 32]);
        let device_signing_key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let device_multikey = arkret_sdk::canonical::ed25519_pubkey_to_did_key_multibase(
            device_signing_key.verifying_key().as_bytes(),
        );
        let created_at = policy.issued_at;
        let certificate = &mut prefix.generation_entries[0].certificate;
        certificate.issued_at = created_at;
        certificate.initial_recovery_policy = endpoint_policy_core(&policy).unwrap();
        use arkret_signatures::endpoint_auth::{
            generation_certificate_input, sign_endpoint_input, sign_generation_anchor_pop,
        };
        sign_generation_anchor_pop(certificate, &[9; 32]).unwrap();
        certificate.authority_proof.signatures = vec![
            sign_endpoint_input(
                &generation_certificate_input(certificate).unwrap(),
                &[11; 32],
            )
            .unwrap(),
        ];
        // Exercise a whole-second expiry: chrono's generic JSON serializer
        // omits .000, whereas the wire contract requires millisecond precision.
        let expires_at = arkret_canonical::Timestamp::from_parts(
            (arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(15)).as_second(),
            0,
        )
        .unwrap();
        let session: arkret_sdk::RecoverySession = serde_json::from_value(serde_json::json!({
            "schema": "ak.schema.recovery_session.v1",
            "request_id": "ak:request:0198ff00-0000-7000-8000-00000000000b",
            "recovery_session_id": "ak:recovery_session:0198ff00-0000-7000-8000-00000000000c",
            "session_grant_ref": {"issuer_id": account_id.station_id,"id":"ak:session_grant:0198ff00-0000-7000-8000-000000000009"},
            "session_grant_cnf_jkt": arkret_sdk::canonical::base64url_encode([5; 32]),
            "account_id": account_id,
            "requesting_device_id": "ak:device:0198ff00-0000-7000-8000-00000000000a",
            "requesting_device_public_key_did": format!("did:key:{device_multikey}"),
            "trust_domain": policy.trust_domain,
            "policy_id": policy.policy_id,
            "policy_revision": policy.policy_revision,
            "identity_model": "pcr_policy",
            "current_device_generation": 1,
            "current_endpoint_auth_bundle": prefix,
            "realm_stream_head": {
                "stream_ref": {"kind": "realm", "realm_id": realm_id},
                "stream_position": 12,
                "commit_id": commit_id,
            },
            "publication_authority_context": {
                "authority_commit_id": commit_id,
                "scope_ref": {"kind": "realm", "realm_id": realm_id},
                "authority_set_policy": {
                    "schema": "ak.schema.authority_set_policy.v1",
                    "authority_set_id": "ak.authority_set.principal_control.v1",
                    "policy_kind": "principal_control",
                    "scope_ref": {"kind": "realm", "realm_id": realm_id},
                    "source_commit_id": commit_id,
                    "authorization_rules": [{
                        "rule_id": "recovery_unlock",
                        "issuer_role": "identity_recovery",
                        "allowed_actions": ["ak.device.reanchor"],
                        "issuers": [{"verification_method": recovery_method}],
                        "min_signature_count": 1,
                    }],
                },
                "allowed_actions": ["ak.device.reanchor"],
            },
            "publication_authority_context_digest": format!("sha256:{}", "ab".repeat(32)),
            "challenge": arkret_sdk::canonical::base64url_encode([2; 32]),
            "state": "pending",
            "expires_at": expires_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            "created_at": created_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            "updated_at": created_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        }))
        .unwrap();
        session.validate_shape().unwrap();
        (words, key_material, summary, session, principal_did)
    }

    #[test]
    fn recovery_unlock_proof_uses_frozen_policy_method_and_single_signature() {
        let (words, key_material, policy, session) = recovery_unlock_fixture();
        let proof = build_recovery_unlock_proof_from_words(&session, &policy, &words).unwrap();
        let arkret_sdk::RecoverySessionProof::RecoveryUnlock(proof) = proof else {
            panic!("expected recovery_unlock proof");
        };
        let policy_method = policy
            .policy
            .as_ref()
            .unwrap()
            .methods
            .iter()
            .find_map(|method| match method {
                arkret_sdk::RecoveryMethod::RecoveryUnlock { keys } => {
                    Some(keys[0].verification_method.clone())
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(proof.verification_method, policy_method);
        let proof_value = serde_json::to_value(&proof).unwrap();
        assert!(
            !proof_value
                .as_object()
                .unwrap()
                .contains_key("recovery_secret_ref")
        );
        assert!(
            !proof_value
                .as_object()
                .unwrap()
                .contains_key("unlock_commitment")
        );

        let transcript = recovery_unlock_transcript(&session, proof.verification_method).unwrap();
        let bytes = arkret_sdk::canonical::canonical_json_bytes(&transcript).unwrap();
        let signature = arkret_sdk::canonical::base64url_decode(proof.signature.as_str()).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&key_material.recovery_proof_public_key)
            .unwrap()
            .verify(&bytes, &signature)
            .unwrap();
    }

    #[test]
    fn verified_replay_reproduces_the_original_signed_request_only() {
        let (words, _, policy, mut session) = recovery_unlock_fixture();
        let proof = build_recovery_unlock_proof_from_words(&session, &policy, &words).unwrap();
        let arkret_sdk::RecoverySessionProof::RecoveryUnlock(unlock) = &proof else {
            panic!("expected recovery_unlock proof");
        };
        let transcript =
            recovery_unlock_transcript(&session, unlock.verification_method.clone()).unwrap();
        session.state = arkret_sdk::RecoverySessionState::Verified;
        session.proof_summary = Some(arkret_models_crypto::RecoverySessionProofSummary {
            kind: RecoveryProofKind::RecoveryUnlock,
            proof_digest: arkret_wire::Hash::new(
                arkret_sdk::canonical::canonical_sha256(&transcript).unwrap(),
            )
            .unwrap(),
        });
        assert_eq!(
            build_recovery_unlock_proof_from_words(&session, &policy, &words).unwrap(),
            proof
        );
        session.proof_summary.as_mut().unwrap().kind = RecoveryProofKind::DidRoot;
        assert!(build_recovery_unlock_proof_from_words(&session, &policy, &words).is_err());
    }

    #[test]
    fn recovery_unlock_proof_rejects_non_frozen_policy_and_wrong_words() {
        let (words, _key_material, mut policy, session) = recovery_unlock_fixture();
        policy.policy_revision += 1;
        assert!(
            build_recovery_unlock_proof_from_words(&session, &policy, &words)
                .unwrap_err()
                .to_string()
                .contains("frozen accepted policy/version")
        );

        let (_words, _key_material, policy, session) = recovery_unlock_fixture();
        let wrong_words = crate::recovery_crypto::format_recovery_key(&[8_u8; 32]);
        assert!(
            build_recovery_unlock_proof_from_words(&session, &policy, &wrong_words)
                .unwrap_err()
                .to_string()
                .contains("does not match one active recovery proof")
        );
    }

    #[test]
    fn pcr_genesis_coordinates_require_exact_ordered_realm_positions() {
        let realm_id =
            arkret_sdk::RealmId::new("ak:realm:AV0aa7N4-6SpEMTq2vRgjNbMjn0vCIqfM5PxnJ-qQpPP")
                .unwrap();
        let create_id =
            arkret_sdk::EventId::new("ak:event:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap();
        let authorize_id =
            arkret_sdk::EventId::new("ak:event:ASgi2U7PbVyNs4UpiQAoXKoHv84g07gpBvuddCGiMMG1")
                .unwrap();
        let commits = [
            committed_ref(create_id.as_str(), 1, &realm_id, 0),
            committed_ref(authorize_id.as_str(), 2, &realm_id, 1),
        ];

        validate_pcr_genesis_coordinates(&realm_id, &create_id, &authorize_id, &commits).unwrap();

        let mut wrong_position = commits.clone();
        wrong_position[1].stream_position = 2;
        assert!(
            validate_pcr_genesis_coordinates(
                &realm_id,
                &create_id,
                &authorize_id,
                &wrong_position,
            )
            .is_err()
        );

        let mut swapped = commits;
        swapped.swap(0, 1);
        assert!(
            validate_pcr_genesis_coordinates(&realm_id, &create_id, &authorize_id, &swapped)
                .is_err()
        );
    }

    #[test]
    fn genesis_policy_uses_explicit_account_station_and_only_recovery_key_method() {
        crate::operation::set_authoring_station_id(None);
        let principal_did =
            arkret_sdk::Did::new("did:webvh:z6mkfixture:principal.example".to_owned()).unwrap();
        let account_id = arkret_sdk::AccountId::new(
            arkret_sdk::project_did_to_core_id(&principal_did).unwrap(),
            arkret_sdk::DidCoreId::new(
                "ak:did_core:webvh:z6mkfixture:onboarding-station.example".to_owned(),
            )
            .unwrap(),
        );
        let key_material =
            arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
                &crate::recovery_crypto::format_recovery_key(&[7_u8; 32]),
                "",
                0,
            )
            .unwrap();
        let signer = crate::event_signer::build_ed25519_signer_with_verification_method(
            [9_u8; 32],
            principal_did.as_str(),
            format!("{principal_did}#founding-device"),
        );

        let value = build_signed_genesis_recovery_policy_with_signer(
            &principal_did,
            &account_id,
            "ak:trust_domain:test",
            &key_material,
            &signer,
        )
        .unwrap();
        let policy: RecoveryPolicy = serde_json::from_value(value).unwrap();

        assert_eq!(policy.account_id, account_id);
        assert_eq!(policy.methods.len(), 1);
        assert!(matches!(
            policy.methods.first(),
            Some(arkret_sdk::RecoveryMethod::RecoveryUnlock { .. })
        ));
    }
}
