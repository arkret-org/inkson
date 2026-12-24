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

use anyhow::Context as _;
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

pub use crate::key_backup::{
    ExpectedDeleteChallengeAnchors, KeyBackupDeleteProofSigner, build_key_backup_delete_request,
};
use crate::transport::TransportClient;

static POLICY_PUBLICATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn endpoint_policy_core(
    policy: &RecoveryPolicy,
) -> anyhow::Result<arkret_wire::EndpointRecoveryPolicyCore> {
    Ok(policy.endpoint_projection()?)
}

/// Verify the original device signature against the AA onboarding chain before
/// signing either kind of recovery proof. The exchange must not trust a key
/// merely because it was supplied in a recovery method of the signed policy.
pub(crate) async fn verify_discovered_policy(
    view: &RecoveryPolicyStatusView,
    bundle: &arkret_wire::EndpointAuthBundle,
    principal: &arkret_sdk::Did,
) -> anyhow::Result<()> {
    let policy = view
        .active_policy
        .as_ref()
        .and_then(|s| s.policy.as_ref())
        .context("no signed active recovery policy")?;
    policy.validate_shape()?;
    let proof = &policy.signature_proof;
    let prefix = format!("{principal}#");
    let device = proof
        .verification_method
        .as_str()
        .strip_prefix(&prefix)
        .context("recovery policy was signed under another DID")?;
    let active = policy.endpoint_projection()?;
    anyhow::ensure!(
        proof.signature_algorithm == RecoverySignatureAlgorithm::Ed25519
            && view.account_id.as_ref() == Some(&policy.account_id)
            && bundle.account_id == policy.account_id,
        "recovery policy signature identity mismatch"
    );
    let bytes = arkret_models_crypto::recovery_policy_signature_transcript_bytes(policy)?;
    let mut verified = false;
    let valid = |key: &arkret_wire::Base64UrlString| -> bool {
        let Ok(bytes_key) = B64.decode(key.as_str()) else {
            return false;
        };
        arkret_signatures::verify_detached_ed25519_signature(
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw { bytes: bytes_key },
            &bytes,
            proof.signature.as_str(),
        )
    };
    for generation in &bundle.generation_entries {
        let cert = &generation.certificate;
        if cert.initial_recovery_policy == active
            && cert.anchor_device_id.as_str() == device
            && valid(&cert.anchor_signing_key)
        {
            verified = true;
        }
        for update in &generation.policy_updates {
            if update.policy != active {
                continue;
            }
            if cert.anchor_device_id.as_str() == device && valid(&cert.anchor_signing_key) {
                verified = true;
            }
            for capability in update
                .authority_proof
                .device_witnesses
                .iter()
                .flatten()
                .chain(
                    update
                        .republication_device_approval
                        .iter()
                        .flat_map(|approval| &approval.capability_path),
                )
            {
                if let arkret_wire::EndpointSubject::HumanDevice {
                    device_id,
                    signing_key,
                    ..
                } = &capability.endpoint_subject
                    && device_id.as_str() == device
                    && valid(signing_key)
                {
                    verified = true;
                }
            }
        }
    }
    anyhow::ensure!(
        verified,
        "no authorized endpoint verifies the original recovery policy signature"
    );
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    garth::endpoint_auth::recovery_generation(
        secure.as_ref(),
        &policy.account_id,
        view.current_device_generation
            .context("missing recovery generation")?,
        &active,
        bundle,
        crate::clock::now_utc(),
    )
    .await?;
    Ok(())
}

/// Return the accepted policy from the already-validated transport DTO.
pub fn active_recovery_policy(outcome: &RecoveryPolicyStatusView) -> Option<RecoveryPolicySummary> {
    outcome
        .active_policy
        .as_ref()
        .filter(|policy| policy.policy_revision > 0)
        .cloned()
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
    let [create_ref, authorize_ref, policy_ref] = &evidence.pcr_genesis_commits;

    let http = api.sdk_http_client()?;
    let resolved_create = http.committed_event_get(&create_ref.event_id).await?;
    let resolved_authorize = http.committed_event_get(&authorize_ref.event_id).await?;
    let initial = evidence.pcr_genesis_unit.initial_policy();
    let policy_digest = arkret_sdk::Hash::new(
        initial.event_digest_with_digest_suite(arkret_sdk::DigestSuite::Sha256)?,
    )?;
    let resolved_policy = http.committed_event_get(&policy_ref.event_id).await?;
    if !policy_ref.matches(&resolved_policy)
        || resolved_policy
            .commit()
            .validate_successor_of(resolved_authorize.commit())
            .is_err()
        || !resolved_policy.reducer_input().is_some_and(|event| {
            accepted_event_matches_genesis_basis(event, initial, &policy_digest)
        })
        || !create_ref.matches(&resolved_create)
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
    commits: &[arkret_wire::CommittedEventRef; 3],
) -> anyhow::Result<()> {
    let [create_ref, authorize_ref, policy_ref] = commits;
    let expected_stream = arkret_sdk::StreamRef::Realm {
        realm_id: principal_control_realm_id.clone(),
    };
    if &create_ref.event_id != create_event_id
        || &authorize_ref.event_id != authorize_event_id
        || create_ref.stream_ref != expected_stream
        || authorize_ref.stream_ref != expected_stream
        || create_ref.stream_position != 0
        || authorize_ref.stream_position != 1
        || policy_ref.stream_ref != expected_stream
        || policy_ref.stream_position != 2
        || policy_ref.commit_id == authorize_ref.commit_id
        || policy_ref.commit_id == create_ref.commit_id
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
    accepted_pcr_genesis_unit.validate_ordered_envelopes()?;
    let original = accepted_pcr_genesis_unit.founding_authorize();
    let payload: arkret_sdk::DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&original.payload)?)?;
    let cert = payload
        .account_generation_certificate
        .ok_or_else(|| anyhow::anyhow!("founding account certificate unavailable"))?;
    let initial = accepted_pcr_genesis_unit.initial_policy();
    let signed: arkret_sdk::RecoveryPolicySetPayload =
        serde_json::from_value(serde_json::to_value(&initial.payload)?)?;
    signed.validate_shape()?;
    anyhow::ensure!(
        cert.account_id == *account_id
            && cert.anchor_device_id == *device_id
            && signed.value.account_id == *account_id
            && initial.require_realm_id()? == *principal_control_realm_id
            && signed.value.policy_revision == 1
            && signed.value.endpoint_projection()? == cert.initial_recovery_policy,
        "founding recovery policy differs from accepted account"
    );
    let policy = fetch_active_recovery_policy(api)
        .await?
        .ok_or_else(|| anyhow::anyhow!("accepted PCR has no active recovery policy"))?;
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
        recovery_policy_certificate: recovery_payload.recovery_policy_certificate,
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
                && payload.recovery_policy_certificate.is_some(),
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
        let (_, entry) = crate::transport::keys::query_verified_device(
            &api.sdk_http_client()?,
            &account,
            device_id.as_str(),
        )
        .await?;
        let entry =
            entry.ok_or_else(|| anyhow::anyhow!("authorized device missing from directory"))?;
        let now = crate::clock::now_utc_canonical();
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
                recovery_policy_certificate: Some(cert),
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
            .recovery_policy_certificate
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
        device_generation: session.current_device_generation,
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

/// Sign only after verifying the authenticated discovery snapshot. No challenge
/// or server-issued session identifier exists until the create reply.
pub(crate) fn build_inline_unlock(
    view: &RecoveryPolicyStatusView,
    possession: &arkret_models_crypto::RecoveryDevicePossessionTranscript,
    words: &str,
    grant_expiry: arkret_canonical::Timestamp,
) -> anyhow::Result<Option<arkret_models_crypto::InlineRecoveryProof>> {
    view.validate_shape()?;
    let summary = view
        .active_policy
        .as_ref()
        .context("missing recovery policy")?;
    let policy = summary.policy.as_ref().context("signed policy missing")?;
    if policy.cooldown_ms.unwrap_or_default() != 0 {
        return Ok(None);
    }
    let context = view
        .publication_authority_context
        .as_ref()
        .context("no executable recovery authority")?;
    let digest = context.checked_recovery_digest(&summary.acceptance_basis_ref)?;
    anyhow::ensure!(
        Some(&digest) == view.publication_authority_context_digest.as_ref(),
        "recovery context digest mismatch"
    );
    let at = crate::clock::now_utc_canonical();
    let expires_at = (at + jiff::SignedDuration::from_secs(300)).min(grant_expiry);
    let normalized = crate::recovery_crypto::normalize_recovery_key_input(words)
        .context("invalid Recovery Key")?;
    let key = arkret_sdk::identity_root::derive_identity_recovery_key_material_from_bip39(
        &normalized,
        "",
        0,
    )?;
    let method = validate_policy_key_material_at(summary, &possession.account_id, &key, at)?;
    anyhow::ensure!(
        context
            .authority_set_policy
            .authorization_rules
            .iter()
            .any(|r| r.rule_id == "recovery_unlock"
                && r.issuers.iter().any(|i| i.verification_method == method)),
        "recovery unlock key absent from current authority"
    );
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("inline recovery nonce: {e}"))?;
    let transcript = arkret_models_crypto::InlineRecoveryTranscript {
        possession: possession.clone(),
        kind: RecoveryProofKind::RecoveryUnlock,
        client_nonce: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(nonce))
            .map_err(anyhow::Error::msg)?,
        audience_id: possession.account_id.station_id.clone(),
        device_generation: view
            .current_device_generation
            .and_then(|n| n.checked_add(1))
            .context("invalid recovery generation")?,
        publication_authority_context_digest: digest,
        verification_method: method,
        expires_at,
        created_at: at,
    };
    anyhow::ensure!(
        transcript.authorized_at_creation(policy, at),
        "inline authority does not match policy"
    );
    let signature = ed25519_dalek::SigningKey::from_bytes(&key.recovery_proof_seed)
        .sign(&transcript.signing_bytes()?);
    Ok(Some(arkret_models_crypto::InlineRecoveryProof {
        kind: transcript.kind,
        client_nonce: transcript.client_nonce,
        audience_id: transcript.audience_id,
        device_generation: transcript.device_generation,
        publication_authority_context_digest: transcript.publication_authority_context_digest,
        verification_method: transcript.verification_method,
        expires_at,
        created_at: at,
        signature: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(
            signature.to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?,
    }))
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
mod tests;
