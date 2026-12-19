//! Durable verification of a first installation's frozen signed roster.
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use arkret_models_kernel::mls_roster_authority::{MlsRosterAddSigningKeys, MlsRosterRecord};
use arkret_sdk::{
    AccountId, CommittedEventFullView, DeviceId,
    MlsMemberRosterAuthorityReadRequestBody as Selector,
    MlsSelfRosterAuthorityReadResponseBody as Page, ScopeRef,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RosterHistoryPhase {
    Pending,
    Complete,
    Frozen(String),
    Suspended(String),
}

/// Retain the actual original and its exact projected key, including when
/// a foreground Commit reaches the shared index ahead of background history.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimEvidence {
    record: std::sync::Arc<MlsRosterRecord>,
    key: MlsRosterAddSigningKeys,
}
impl PartialEq for ClaimEvidence {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}
impl ClaimEvidence {
    fn verify(&self) -> Result<(), String> {
        let MlsRosterRecord::Add {
            claim_attestation,
            claim_issuer_resolution,
            proposal_wire_base64url,
            ..
        } = self.record.as_ref()
        else {
            return Err("retained claim evidence is not an Add original".into());
        };
        if arkret_canonical::canonical_sha256(self.record.as_ref()).map_err(unavailable)?
            != self.key.record_digest.as_str()
            || self
                .key
                .claim_attestation_signing_key
                .verification_method
                .as_str()
                != claim_attestation.signature.kid.as_str()
        {
            return Err(
                "retained claim evidence differs from its original digest or method".into(),
            );
        }
        arkret_sdk::verify_mls_claim_add_proposal(proposal_wire_base64url, claim_attestation)
            .map_err(unavailable)?;
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            claim_attestation,
            &claim_attestation.issuer_station_id,
            claim_issuer_resolution,
        )
        .map_err(unavailable)?;
        let raw = arkret_canonical::base64url_decode(
            self.key
                .claim_attestation_signing_key
                .public_key_base64url
                .as_str(),
        )
        .map_err(unavailable)?;
        let public: [u8; 32] = raw
            .try_into()
            .map_err(|_| "retained claim signing key is not Ed25519".to_owned())?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &public,
            self.key
                .claim_attestation_signing_key
                .verification_method
                .as_str(),
            &claim_attestation.signing_bytes().map_err(unavailable)?,
            &claim_attestation.signature,
        )
        .map_err(unavailable)
    }
}

/// The encrypted account store publishes this original installation evidence
/// with the corresponding joined checkpoint and owed Welcome consumption.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RosterHistoryTask {
    pub account: AccountId,
    pub device: DeviceId,
    pub installation: Selector,
    pub excerpt: Arc<Vec<Page>>,
    pub full_prefix: Arc<Vec<Page>>,
    pub ancestry: Arc<Vec<CommittedEventFullView>>,
    #[serde(skip)]
    pub(crate) installation_verification: Arc<OnceLock<Result<(), String>>>,
    pub claims: BTreeMap<String, ClaimEvidence>,
    #[serde(default)]
    pub conflicting_claim: Option<ClaimEvidence>,
    pub phase: RosterHistoryPhase,
    pub revision: u64,
    pub paused_reason: Option<String>,
}

// All account-store mutations advance the task's revision under the same
// state-store writer, including frozen status and appended evidence.
impl PartialEq for RosterHistoryTask {
    fn eq(&self, other: &Self) -> bool {
        self.account == other.account
            && self.device == other.device
            && self.installation == other.installation
            && self.revision == other.revision
    }
}

impl RosterHistoryTask {
    pub(crate) fn new(
        account: AccountId,
        device: DeviceId,
        installation: Selector,
        excerpt: Vec<Page>,
        target: CommittedEventFullView,
    ) -> Result<Self, String> {
        arkret_sdk::VerifiedMlsMemberRoster::verify(&excerpt, &installation)
            .map_err(|e| e.to_string())?;
        if installation.caller_actor_id.as_account_id() != Some(&account)
            || target.event.event_id != installation.target_commit_event_ref
            || target.event.scope_ref != installation.effective_scope
            || installation.installation_nonce.is_none()
        {
            return Err(
                "roster installation differs from its own account and accepted target".into(),
            );
        }
        let mut task = Self {
            account,
            device,
            installation,
            excerpt: Arc::new(excerpt),
            full_prefix: Arc::default(),
            ancestry: Arc::new(vec![target]),
            installation_verification: Arc::new(OnceLock::from(Ok(()))),
            claims: BTreeMap::new(),
            conflicting_claim: None,
            phase: RosterHistoryPhase::Pending,
            revision: 0,
            paused_reason: None,
        };
        task.claims = Self::claim_index(&task.excerpt)?;
        Ok(task)
    }

    /// Only memoize immutable signature and selector checks. A cold account
    /// load initializes a new cache; live session/authorization gates and the
    /// background verification still run independently.
    pub(crate) fn verify_installation(&self) -> Result<(), String> {
        self.installation_verification
            .get_or_init(|| {
                arkret_sdk::VerifiedMlsMemberRoster::verify(&self.excerpt, &self.installation)
                    .map(|_| ())
                    .map_err(unavailable)
            })
            .clone()
    }

    pub(crate) fn key(&self) -> Result<String, String> {
        let genesis = &self
            .excerpt
            .first()
            .ok_or("roster installation has no signed manifest")?
            .roster
            .manifest
            .genesis_event_ref;
        arkret_canonical::canonical_sha256(&(
            &self.account,
            &self.device,
            &self.installation.effective_scope,
            genesis,
        ))
        .map_err(|e| e.to_string())
    }

    pub(crate) fn scope(&self) -> &ScopeRef {
        &self.installation.effective_scope
    }

    pub(crate) fn frozen_request(&self) -> Result<Selector, String> {
        let plan = self
            .excerpt
            .first()
            .and_then(|page| page.roster.installation.as_ref())
            .ok_or("roster installation plan is missing")?;
        let mut request = self.installation.clone();
        request.installation_nonce = None;
        request.full_manifest_digest = Some(plan.manifest.full_manifest_digest.clone());
        request.cursor = None;
        Ok(request)
    }

    pub(crate) fn claim_index(pages: &[Page]) -> Result<BTreeMap<String, ClaimEvidence>, String> {
        let mut claims = BTreeMap::new();
        for page in pages {
            let mut keys = page.add_signing_keys.iter();
            for record in &page.roster.records {
                let MlsRosterRecord::Add {
                    claim_attestation, ..
                } = record
                else {
                    continue;
                };
                let key = keys.next().ok_or("MLS roster Add key missing")?;
                let evidence = ClaimEvidence {
                    record: std::sync::Arc::new(record.clone()),
                    key: key.clone(),
                };
                if claims
                    .insert(claim_attestation.claim_id.as_str().to_owned(), evidence)
                    .is_some()
                {
                    return Err("MLS roster repeats a claim".into());
                }
            }
            if keys.next().is_some() {
                return Err("MLS roster has surplus Add keys".into());
            }
        }
        Ok(claims)
    }

    pub(crate) fn observe_claims(
        &mut self,
        claims: BTreeMap<String, ClaimEvidence>,
    ) -> Result<(), String> {
        for (claim, evidence) in claims {
            if let Some(original) = self.claims.get(&claim) {
                if original != &evidence {
                    let result = original.verify().and_then(|()| evidence.verify());
                    let error = match result {
                        Ok(()) => {
                            let error = "MLS claim conflicts with a previously verified original"
                                .to_owned();
                            self.phase = RosterHistoryPhase::Frozen(error.clone());
                            error
                        }
                        Err(error) => {
                            self.phase = RosterHistoryPhase::Suspended(error.clone());
                            error
                        }
                    };
                    self.conflicting_claim = Some(evidence);
                    return Err(error);
                }
            } else {
                self.claims.insert(claim, evidence);
            }
        }
        Ok(())
    }

    fn verify_prefix(&self) -> Result<(), String> {
        if self.full_prefix.is_empty() {
            return Ok(());
        }
        let request = self.frozen_request()?;
        arkret_sdk::verify_frozen_member_roster_prefix(&self.full_prefix, &request)
            .map_err(|e| e.to_string())?;
        let full = self
            .full_prefix
            .iter()
            .flat_map(|page| &page.roster.records)
            .collect::<Vec<_>>();
        for page in self.excerpt.iter() {
            let view = page
                .roster
                .installation
                .as_ref()
                .ok_or("roster installation page is missing")?;
            for (source, record) in view.sources.iter().zip(&page.roster.records) {
                if let Some(original) =
                    full.get(usize::try_from(source.record_index).map_err(|e| e.to_string())?)
                {
                    if arkret_canonical::canonical_json_bytes(*original)
                        .map_err(|e| e.to_string())?
                        != arkret_canonical::canonical_json_bytes(record)
                            .map_err(|e| e.to_string())?
                    {
                        return Err(
                            "frozen roster source differs from the original installation".into(),
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn verify_roster_pins(pages: &[Page]) -> Result<(), String> {
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    garth::endpoint_auth::check_roster_prefixes(pages, |owner| {
        garth::endpoint_auth::retained_pins(secure.as_ref(), owner)
    })
    .map_err(|e| e.to_string())
}

fn unavailable(description: impl ToString) -> String {
    description.to_string()
}

/// Advance a single page or public original, preserving the original target
/// even when the live Realm head moves. Only independently verified conflicts
/// are frozen; missing evidence leaves the same task resumable.
pub(crate) async fn advance(
    api: &crate::transport::TransportClient,
    task: &mut RosterHistoryTask,
) -> Result<(), String> {
    use arkret_event_draft::EventPayloadExt as _;
    let session = crate::transport::auth::AuthoringSessionFence::capture().map_err(unavailable)?;
    let http = api.sdk_http_client().map_err(unavailable)?;
    let source = crate::transport::own_station_results::client_for_http(&http)
        .await
        .map_err(unavailable)?;
    if source.session().map_err(unavailable)?.account_id() != &task.account {
        return Err("roster history belongs to another authenticated account".into());
    }
    // Recheck the original signed foreground context on every resume.
    if let Err(error) =
        arkret_sdk::VerifiedMlsMemberRoster::verify(&task.excerpt, &task.installation)
            .map_err(unavailable)
            .and_then(|_| verify_roster_pins(&task.excerpt))
    {
        task.phase = RosterHistoryPhase::Suspended(error);
        return Ok(());
    }
    if !task.full_prefix.is_empty() {
        let frozen = task.frozen_request()?;
        if arkret_sdk::verify_frozen_member_roster_prefix(&task.full_prefix, &frozen).is_err() {
            // The installation remains intact; rebuild a locally damaged
            // background prefix from the exact original manifest.
            Arc::make_mut(&mut task.full_prefix).clear();
        } else if let Err(error) = task.verify_prefix() {
            task.phase = RosterHistoryPhase::Frozen(error);
            return Ok(());
        } else {
            let claims = RosterHistoryTask::claim_index(&task.full_prefix)?;
            if task.observe_claims(claims).is_err() {
                return Ok(());
            }
        }
    }
    let mut request = task.frozen_request()?;
    let expected_pages = task.excerpt[0].roster.manifest.page_count;
    if (task.full_prefix.len() as u64) < expected_pages {
        request.cursor = task
            .full_prefix
            .last()
            .and_then(|page| page.roster.next_cursor.clone());
        let result = crate::transport::EndpointClients::new(api.clone())
            .mls()
            .unverified_member_roster_authority_page(&request)
            .await;
        let page = match result {
            Ok(page) => page,
            Err(error) => {
                if request.cursor.is_some()
                    && error
                        .downcast_ref::<arkret_sdk::http_client::Error>()
                        .is_some_and(|error| {
                            matches!(
                                error,
                                arkret_sdk::http_client::Error::Api { status: 410, .. }
                            )
                        })
                {
                    Arc::make_mut(&mut task.full_prefix).clear();
                    task.paused_reason = Some(
                        "Frozen roster continuation expired; restarting this exact manifest".into(),
                    );
                    return Ok(());
                }
                return Err(error.to_string());
            }
        };
        Arc::make_mut(&mut task.full_prefix).push(page);
        if let Err(error) = task
            .verify_prefix()
            .and_then(|()| verify_roster_pins(&task.full_prefix))
        {
            task.phase = RosterHistoryPhase::Frozen(error);
            return Ok(());
        }
        let claims = RosterHistoryTask::claim_index(&task.full_prefix)?;
        if task.observe_claims(claims).is_err() {
            return Ok(());
        }
        session.check_session_identity().map_err(unavailable)?;
        task.paused_reason = None;
        return Ok(());
    }
    request.cursor = None;
    let foreground = arkret_sdk::VerifiedMlsMemberRoster::verify(&task.excerpt, &task.installation)
        .map_err(unavailable)?;
    let complete = arkret_sdk::VerifiedMlsMemberRoster::verify(&task.full_prefix, &request)
        .map_err(unavailable)?;
    if let Err(error) = foreground.verify_frozen_history(&complete) {
        task.phase = RosterHistoryPhase::Frozen(error.to_string());
        return Ok(());
    }
    let target = task
        .ancestry
        .first()
        .ok_or("roster history target is missing")?;
    if target.event.event_id != request.target_commit_event_ref {
        return Err("roster history target changed".into());
    }
    let manifest = &task.excerpt[0].roster.manifest;
    if (task.ancestry.len() as u64) < request.target_epoch {
        let prior = task
            .ancestry
            .last()
            .ok_or("roster ancestry is missing")?
            .event
            .as_mls_commit()
            .map_err(unavailable)?
            .base_group_state_ref()
            .clone();
        let original =
            garth::own_station_results::read_window_dependency_by_event_id(&source, &prior)
                .await
                .map_err(unavailable)?
                .full()
                .map_err(unavailable)?
                .clone();
        if original.event.event_id != prior || original.event.scope_ref != request.effective_scope {
            task.phase = RosterHistoryPhase::Frozen(
                "roster ancestor differs from its accepted original".into(),
            );
            return Ok(());
        }
        Arc::make_mut(&mut task.ancestry).push(original);
        task.paused_reason = None;
        return Ok(());
    }
    let peer = complete.peer_request();
    let genesis_request = arkret_sdk::mls_roster_genesis_material_request(peer, manifest);
    let genesis = api
        .http()
        .self_mls_group_state_material(&genesis_request)
        .await
        .map_err(unavailable)?;
    let payload = target.event.as_mls_commit().map_err(unavailable)?;
    let target_request = arkret_sdk::MlsMemberGroupStateMaterialReadRequestBody {
        effective_scope: request.effective_scope.clone(),
        epoch: request.target_epoch,
        group_state_event_id: target.event.event_id.clone(),
        caller_actor_id: request.caller_actor_id.clone(),
        target_commit_event_ref: request.target_commit_event_ref.clone(),
        target_epoch: request.target_epoch,
        group_info_ref: payload.group_info_ref().clone(),
        ratchet_tree_ref: payload.ratchet_tree_ref().clone(),
        max_response_bytes: None,
    };
    let material = api
        .http()
        .self_mls_group_state_material(&target_request)
        .await
        .map_err(unavailable)?;
    let records = task
        .full_prefix
        .iter()
        .flat_map(|page| &page.roster.records)
        .collect::<Vec<_>>();
    let mut recovery_material = BTreeMap::new();
    for record in &records {
        if let MlsRosterRecord::Recovery { commit_event, .. } = record {
            let selector = arkret_sdk::mls_roster_recovery_material_request(record, peer)
                .map_err(unavailable)?;
            let material = api
                .http()
                .self_mls_group_state_material(&selector)
                .await
                .map_err(unavailable)?;
            if recovery_material
                .insert(commit_event.event_id.clone(), material)
                .is_some()
            {
                task.phase =
                    RosterHistoryPhase::Frozen("frozen roster repeats a recovery base".into());
                return Ok(());
            }
        }
    }
    let revision = payload.governance_binding().key_access_revision();
    let cut = arkret_sdk::MlsGroupValue {
        effective_scope: request.effective_scope.clone(),
        genesis_event_ref: manifest.genesis_event_ref.clone(),
        cipher_suite: arkret_sdk::NonEmptyString::new(
            arkret_sdk::ARKRET_MLS_CIPHERSUITE_CANONICAL_ID,
        )
        .map_err(unavailable)?,
        current_mls_commit_event_ref: target.event.event_id.clone(),
        epoch: request.target_epoch,
        current_key_access_revision: revision,
        covered_key_access_revision: revision,
        public_tree_ref: payload.ratchet_tree_ref().clone(),
    };
    if let Err(error) = arkret_sdk::verify_mls_current_roster_bindings(
        &request,
        &task.full_prefix,
        &cut,
        target,
        &material,
        &genesis,
        &recovery_material,
    ) {
        task.phase = RosterHistoryPhase::Frozen(error);
        return Ok(());
    }

    let commits = task.ancestry.iter().rev().cloned().collect::<Vec<_>>();
    let projection =
        match arkret_sdk::replay_mls_roster_installation(
            peer,
            manifest,
            &records,
            &commits,
            &genesis,
            &material,
            &BTreeMap::new(),
        ) {
            Ok(Some(projection)) => projection,
            Ok(None) => return Err(
                "required private allocation evidence unavailable for independent roster replay"
                    .into(),
            ),
            Err(error) => {
                task.phase = RosterHistoryPhase::Frozen(error);
                return Ok(());
            }
        };
    let plan = task.excerpt[0]
        .roster
        .installation
        .as_ref()
        .ok_or("roster installation plan missing")?;
    let selected = task
        .excerpt
        .iter()
        .flat_map(|page| {
            page.roster
                .installation
                .iter()
                .flat_map(|view| &view.sources)
        })
        .cloned()
        .collect::<Vec<_>>();
    if plan.manifest.governance_generation != projection.governance_generation
        || plan.manifest.target_ratchet_tree_ref != projection.target_ratchet_tree_ref
        || selected != projection.sources
    {
        task.phase = RosterHistoryPhase::Frozen(
            "frozen roster sources differ from independently replayed RFC history".into(),
        );
        return Ok(());
    }
    session.check_session_identity().map_err(unavailable)?;
    source.check_session().map_err(unavailable)?;
    task.phase = RosterHistoryPhase::Complete;
    task.paused_reason = None;
    Ok(())
}
