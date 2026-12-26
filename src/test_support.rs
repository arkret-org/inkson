//! Single authoritative source for cross-module test fixtures.
//!
//! Before this module every test file re-derived the same identifiers from the
//! same literals: roughly twenty near-identical `test_authority` / `device_id`
//! / `realm_id` helpers, several of them subtly different (one accepted only
//! the `ak:did_core:` form, one projected a `did:` first). A wire-shape change
//! therefore had twenty landing sites and no single place to fix.
//!
//! Constructors here take the widest input each identifier accepts and panic on
//! a malformed fixture, because a fixture that cannot be built is a broken test
//! rather than a runtime condition worth propagating.

pub(crate) mod content;

/// Station used by fixtures that do not care which Station issued the account.
/// Matches the literal the per-module helpers agreed on before unification.
pub(crate) const STATION_ID: &str = "ak:did_core:web:principal.example";

/// Station used by the fixtures that model a remote server rather than the
/// local principal Station.
pub(crate) const SERVER_STATION_ID: &str = "ak:did_core:web:server.example";

/// Core id from either a stable `ak:did_core:` id or a resolvable `did:` URI.
pub(crate) fn core_id(value: &str) -> arkret_sdk::DidCoreId {
    crate::mls_api_helpers::principal_core_id(value)
        .unwrap_or_else(|error| panic!("fixture principal `{value}` is not a core id: {error}"))
}

/// Account authored at [`STATION_ID`].
pub(crate) fn authority(principal: &str) -> arkret_sdk::AccountId {
    authority_at_station(principal, STATION_ID)
}

/// Account authored at an explicit Station, for the tests whose subject is the
/// Station split itself (same principal, two servers).
pub(crate) fn authority_at_station(principal: &str, station: &str) -> arkret_sdk::AccountId {
    arkret_sdk::AccountId::new(core_id(principal), core_id(station))
}

/// Complete account actor at [`STATION_ID`].
pub(crate) fn account_actor(principal: &str) -> arkret_sdk::ActorId {
    arkret_sdk::ActorId::account(authority(principal))
}

pub(crate) fn device_id(value: &str) -> arkret_sdk::DeviceId {
    arkret_sdk::DeviceId::new(value.to_owned())
        .unwrap_or_else(|error| panic!("fixture device `{value}` is invalid: {error}"))
}

/// Mark a locally generated KeyPackage as the exact authority-claimed record
/// consumed by an MLS Add. The MLS runtime intentionally refuses published
/// packages because only a claim gives the Welcome a durable recipient key.
pub(crate) fn claimed_mls_key_package(
    mut record: arkret_sdk::MlsKeyPackageRecord,
    issued_at_ms: u64,
) -> arkret_sdk::MlsKeyPackageRecord {
    record.state = arkret_sdk::MlsKeyPackageState::Claimed;
    record.claim_id = Some(arkret_wire::KeypackageClaimId::new_v7_at(issued_at_ms).to_string());
    record
}

/// Issue the portable proof for tests that construct an Account claim from real MLS bytes.
pub(crate) fn account_claim_attestation(
    package: &arkret_sdk::MlsKeyPackageRecord,
    claim_id: &str,
    authorization_ref: &str,
    expires_at: arkret_canonical::Timestamp,
) -> arkret_wire::KeyPackageClaimAttestation {
    use ed25519_dalek::{Signer, SigningKey};
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let mut proof: arkret_wire::KeyPackageClaimAttestation = serde_json::from_value(
        fixture["existing_member_leaf_allocation"]["first_outcome"]["claims"][0]["claim_attestation"].clone(),
    ).unwrap();
    let bytes = arkret_sdk::base64url_decode(package.keypackage.as_bytes()).unwrap();
    let leaf = arkret_sdk::mls::author_leaf_from_key_package_bytes(&bytes, 0).unwrap();
    proof.endpoint_bundle_ref =
        arkret_sdk::mls::endpoint_bundle_ref_from_key_package_bytes(&bytes).unwrap();
    proof.actor_id = package.actor_id.clone();
    let station = &package.actor_id.as_account_id().unwrap().station_id;
    proof.issuer_station_id = station.clone();
    proof.signature.kid = arkret_sdk::NonEmptyString::new(format!(
        "{}#test-key",
        station.to_string().replacen("ak:did_core:", "did:", 1)
    ))
    .unwrap();
    proof.authorization_event_ref = arkret_sdk::EventId::new(authorization_ref).unwrap();
    proof.endpoint = match &package.endpoint {
        arkret_sdk::MlsEndpointIdentity::HumanDevice { device_id, .. } => {
            arkret_wire::EndpointId::Device {
                device_id: device_id.clone(),
            }
        }
        arkret_sdk::MlsEndpointIdentity::AgentRuntime {
            verification_method,
            agent_key_authorize_event_id,
            ..
        } => {
            assert_eq!(agent_key_authorize_event_id, &proof.authorization_event_ref);
            arkret_wire::EndpointId::AgentRuntime {
                verification_method: verification_method.clone(),
            }
        }
        _ => panic!("fixture requires an Account KeyPackage"),
    };
    proof.claim_id = arkret_wire::KeypackageClaimId::new(claim_id).unwrap();
    proof.keypackage_ref =
        arkret_sdk::NonEmptyString::new(package.keypackage_ref.to_string()).unwrap();
    proof.leaf_signature_key_base64url =
        arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(leaf.signature_key)).unwrap();
    proof.claimed_at = package.created_at;
    proof.expires_at = expires_at;
    proof.target_membership_commit_id = None;
    proof.leaf_allocation_digest = None;
    let signature = SigningKey::from_bytes(&[29; 32]).sign(&proof.signing_bytes().unwrap());
    proof.signature.signature =
        arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode(signature.to_bytes()))
            .unwrap();
    proof
}

fn detached_signature(
    _context: arkret_sdk::DetachedSignatureContext,
    seed: u8,
) -> arkret_sdk::DetachedObjectSignature {
    arkret_sdk::DetachedObjectSignature {
        verification_method: arkret_sdk::DidUrl::new("did:web:authority.example#key-1").unwrap(),
        created_at: "2026-09-22T00:00:00.000Z".parse().unwrap(),
        signature: arkret_sdk::Base64UrlString::new(arkret_sdk::base64url_encode([seed; 64]))
            .unwrap(),
    }
}

/// Wrap an SDK-produced Commit envelope in the two formal accepted carriers
/// consumed by MLS clients: the typed Event and its Station StreamCommit.
/// Signature verification is deliberately outside this fixture's scope; the
/// consumer APIs take an already verified `CommittedEventFullView`.
pub(crate) fn accepted_mls_commit(
    effective_scope: &arkret_sdk::ScopeRef,
    actor_id: arkret_sdk::ActorId,
    envelope: &arkret_sdk::MlsCommitEnvelope,
    base_group_state_ref: arkret_sdk::EventId,
    commit_seed: u8,
    public_material: (Vec<u8>, Vec<u8>),
) -> arkret_sdk::CommittedEventFullView {
    let binding = arkret_sdk::MlsGovernanceBindingPayload::new(
        effective_scope.clone(),
        Some(base_group_state_ref.clone()),
        envelope.epoch.checked_sub(1).unwrap(),
        envelope.epoch,
        0,
    )
    .unwrap();
    accepted_mls_commit_with_binding(actor_id, envelope, binding, commit_seed, public_material)
}

pub(crate) fn accepted_mls_commit_with_binding(
    actor_id: arkret_sdk::ActorId,
    envelope: &arkret_sdk::MlsCommitEnvelope,
    binding: arkret_sdk::MlsGovernanceBindingPayload,
    commit_seed: u8,
    public_material: (Vec<u8>, Vec<u8>),
) -> arkret_sdk::CommittedEventFullView {
    let effective_scope = binding.effective_scope().clone();
    let base_group_state_ref = binding.base_group_state_ref().unwrap().clone();
    let (info, tree) = content::public_refs(&public_material.0, &public_material.1);
    let payload = arkret_sdk::MlsCommitPayload::new(
        base_group_state_ref.clone(),
        binding.key_access_revision(),
        envelope,
        binding,
        info,
        tree,
    )
    .unwrap();
    let at =
        arkret_sdk::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let event = arkret_sdk::TypedEventDraft::<arkret_sdk::event_spec::MlsCommit>::new(
        effective_scope.clone(),
        actor_id,
        payload,
    )
    .unwrap()
    .author_with_digest_suite(at, arkret_sdk::DigestSuite::Sha256)
    .unwrap()
    .into_event();
    let realm_id = effective_scope.realm_id().cloned();
    let stream_position = envelope.epoch;
    let commit = arkret_sdk::StreamCommit {
        commit_id: arkret_sdk::StreamCommitId::from_digest([commit_seed; 32]),

        stream_ref: arkret_sdk::StreamRef::from_scope(&effective_scope, realm_id).unwrap(),
        stream_position,
        previous_commit_ref: Some(arkret_sdk::StreamCommitId::from_digest(
            [commit_seed.wrapping_sub(1); 32],
        )),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: arkret_sdk::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            base_group_state_ref,
        ),
        committed_at: at,
        producer_signer_fact_digest: None,
        signature: detached_signature(
            arkret_sdk::DetachedSignatureContext::StreamCommit,
            commit_seed,
        ),
    };
    let accepted = arkret_sdk::CommittedEventFullView { commit, event };
    accepted.validate_shape().unwrap();
    accepted
}

/// Bind an SDK Welcome draft to the exact accepted Commit it accompanies.
/// The caller supplies the already authenticated recipient Actor because a
/// human MLS endpoint intentionally contains only the principal and device.
pub(crate) fn accepted_mls_welcome(
    draft: &arkret_sdk::MlsWelcomeDraft,
    recipient_actor_id: arkret_sdk::ActorId,
    accepted_commit: &arkret_sdk::CommittedEventFullView,
    delivery_time_ms: u64,
) -> arkret_sdk::MlsWelcomeDelivery {
    let recipient_endpoint = match &draft.recipient {
        arkret_sdk::MlsEndpointIdentity::HumanDevice { device_id, .. }
        | arkret_sdk::MlsEndpointIdentity::RealmDevice { device_id, .. } => {
            arkret_sdk::EndpointId::Device {
                device_id: device_id.clone(),
            }
        }
        arkret_sdk::MlsEndpointIdentity::AgentRuntime {
            verification_method,
            ..
        } => arkret_sdk::EndpointId::AgentRuntime {
            verification_method: verification_method.clone(),
        },
    };
    let delivery = arkret_sdk::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new_v7_at(delivery_time_ms),

        effective_scope: accepted_commit.event.scope_ref.clone(),
        commit_event_ref: accepted_commit.event.event_id.clone(),
        recipient_actor_id,
        recipient_endpoint,
        keypackage_claim_ref: draft.keypackage_claim_ref.clone(),
        ciphertext_base64url: draft.ciphertext_base64url.clone(),
        producer_proof: detached_signature(
            arkret_sdk::DetachedSignatureContext::MlsWelcomeDelivery,
            0x77,
        ),
    };
    delivery.validate_shape().unwrap();
    delivery
}

pub(crate) fn realm_id(value: &str) -> arkret_sdk::RealmId {
    arkret_sdk::RealmId::new(value.to_owned())
        .unwrap_or_else(|error| panic!("fixture realm `{value}` is invalid: {error}"))
}

#[cfg(test)]
pub(crate) mod committed_event;

pub(crate) use committed_event::fixture_expiry;

pub(crate) async fn retain_anchor(
    observed: arkret_canonical::Timestamp,
) -> (
    crate::secure_key_store::DefaultSecureKeyStoreTestGuard,
    crate::state::PersistedDeviceAuthoringAuthority,
) {
    let f = committed_event::endpoint_anchor();
    let outcome = committed_event::anchor_directory(observed);
    let store = std::sync::Arc::new(garth::MemorySecureKeyStore::default());
    garth::endpoint_auth::verified_directory_device(
        store.as_ref(),
        &f.account,
        &f.device_id,
        &outcome,
        observed,
    )
    .await
    .unwrap();
    let guard = crate::secure_key_store::DefaultSecureKeyStoreTestGuard::replace(store);
    let persisted = crate::state::PersistedDeviceAuthoringAuthority {
        account_id: f.account.clone(),
        device_id: f.device_id.clone(),
        device_projection: outcome.device_keys[0].device_keys[&f.device_id]
            .device_projection
            .clone(),
        authoring_generation: crate::identity::authoring_generation::AuthoringGeneration {
            authority_model:
                crate::identity::authoring_generation::AuthoringAuthorityModel::AcceptedDevice,
            authority_principal_id: f.account.principal_id.clone(),
            generation_ref: "1".into(),
        },
    };
    (guard, persisted)
}

/// Resolvable DID for a principal given in either accepted form.
///
/// `ActiveAccountContext::new` re-projects this DID and rejects the context
/// when it disagrees with the authority, so a fixture must derive both from the
/// same input rather than pairing an arbitrary DID with an arbitrary account.
pub(crate) fn did(principal: &str) -> arkret_sdk::Did {
    let value = match principal.strip_prefix("ak:did_core:web:") {
        Some(rest) => format!("did:web:{rest}"),
        None => principal.to_owned(),
    };
    arkret_sdk::Did::new(value.clone())
        .unwrap_or_else(|error| panic!("fixture principal `{value}` is not a DID: {error}"))
}

/// Builder for a signed-in account context.
///
/// The two call sites that needed one had drifted apart in every field that is
/// not load-bearing (profile id strategy, resolution metadata, default server),
/// which made it impossible to tell which differences were deliberate. The
/// builder keeps one construction path and makes each deviation an explicit
/// call.
pub(crate) struct AccountFixture {
    principal: String,
    station: String,
    profile_id: String,
    device: String,
    server_url: String,
    method_history_head: String,
    version_id: String,
    resolution_event_ref: String,
    updated_at: arkret_canonical::Timestamp,
}

impl AccountFixture {
    pub(crate) fn new(principal: &str) -> Self {
        Self {
            principal: principal.to_owned(),
            station: STATION_ID.to_owned(),
            profile_id: "ak:profile:019b0000-0000-7000-8000-000000000001".to_owned(),
            device: "ak:device:01964137-0000-7000-8000-000000000001".to_owned(),
            server_url: "https://local.host".to_owned(),
            method_history_head: "head-1".to_owned(),
            version_id: "1".to_owned(),
            resolution_event_ref: format!("ak:event:{}", "A".repeat(44)),
            updated_at: arkret_canonical::Timestamp::now(),
        }
    }

    pub(crate) fn station(mut self, station: &str) -> Self {
        self.station = station.to_owned();
        self
    }

    pub(crate) fn profile_id(mut self, profile_id: String) -> Self {
        self.profile_id = profile_id;
        self
    }

    pub(crate) fn device(mut self, device: &str) -> Self {
        self.device = device.to_owned();
        self
    }

    pub(crate) fn server_url(mut self, server_url: &str) -> Self {
        self.server_url = server_url.to_owned();
        self
    }

    pub(crate) fn resolution(
        mut self,
        method_history_head: &str,
        version_id: &str,
        resolution_event_ref: &str,
    ) -> Self {
        self.method_history_head = method_history_head.to_owned();
        self.version_id = version_id.to_owned();
        self.resolution_event_ref = resolution_event_ref.to_owned();
        self
    }

    pub(crate) fn updated_at(mut self, updated_at: arkret_canonical::Timestamp) -> Self {
        self.updated_at = updated_at;
        self
    }

    pub(crate) fn authority(&self) -> arkret_sdk::AccountId {
        authority_at_station(self.principal.as_str(), self.station.as_str())
    }

    pub(crate) fn build(self) -> crate::identity::active_account::ActiveAccountContext {
        let authority = self.authority();
        crate::identity::active_account::ActiveAccountContext::new(
            self.profile_id,
            authority,
            arkret_sdk::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap(),
            arkret_sdk::PrincipalResolutionProjection {
                did: did(self.principal.as_str()),
                method_history_head: self.method_history_head,
                version_id: self.version_id,
                resolution_event_ref: self.resolution_event_ref,
                updated_at: self.updated_at,
            },
            device_id(self.device.as_str()),
            url::Url::parse(self.server_url.as_str()).expect("fixture server url"),
        )
        .expect("fixture account context")
    }
}

/// Complete the Realm identity and policy portion of a test current cut.
/// Existing rows remain authoritative, including intentionally invalid values.
/// Direct's policy is fixed by its genesis and has no editable baseline.
pub(crate) fn complete_realm_baseline(
    entries: &mut Vec<arkret_wire::CurrentState>,
    purpose: arkret_sdk::RealmPurpose,
) {
    use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState};
    let direct = purpose == arkret_sdk::RealmPurpose::DirectConversation;
    let genesis = arkret_sdk::RealmGenesis::new(
        purpose,
        arkret_sdk::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_sdk::TrustDomainId::new("ak:trust_domain:principal.example").unwrap(),
        arkret_sdk::SecurityClass::Standard,
        core_id(STATION_ID),
        if direct {
            arkret_sdk::JoinRule::Closed
        } else {
            arkret_sdk::JoinRule::Invite
        },
        arkret_sdk::HistoryAccess::SinceJoin,
        arkret_sdk::Discoverability::InviteOnly,
        None,
        None,
    )
    .unwrap();
    let mut insert = |selector, position: u8, value| {
        if !entries.iter().any(
            |CurrentState::Value {
                 selector: existing, ..
             }| existing == &selector,
        ) {
            entries.push(CurrentState::Value {
                selector,
                revision: CurrentRevision {
                    commit_id: arkret_wire::StreamCommitId::from_digest([0x20 + position; 32]),
                    stream_position: position.into(),
                },
                value,
            });
        }
    };
    insert(CurrentSelector::RealmGenesis, 0, serde_json::json!(genesis));
    if !direct {
        insert(
            CurrentSelector::RealmProfile,
            1,
            serde_json::json!(arkret_sdk::RealmProfile::new("Fixture").unwrap()),
        );
        insert(CurrentSelector::RealmSettings, 2, realm_settings());
    }
}

fn complete_mls_realm(entries: &mut Vec<arkret_wire::CurrentState>) {
    if !entries.iter().any(|row| {
        matches!(
            row,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmGenesis,
                ..
            }
        )
    }) {
        complete_realm_baseline(entries, arkret_sdk::RealmPurpose::Collaboration);
    }
}

/// Install the authority-signed `CurrentSelector::MlsGroup` result for one
/// effective scope.
///
/// This is the single client-side evidence that a scope has an accepted
/// `ak.mls.genesis` and is therefore irreversibly RFC 9420: there is no
/// create-locked content scheme, encryption profile or epoch cell any more, so
/// the fixture installs exactly the current result the Realm snapshot carries.
pub(crate) fn install_accepted_mls_group(
    state: &mut crate::state::LocalStateStore,
    effective_scope: &arkret_sdk::ScopeRef,
) {
    install_accepted_mls_group_at_epoch(state, effective_scope, 0, 0);
}

/// The same current result at an explicit epoch and key-access revision, for
/// tests that need a group past its genesis epoch.
pub(crate) fn install_accepted_mls_group_at_epoch(
    state: &mut crate::state::LocalStateStore,
    effective_scope: &arkret_sdk::ScopeRef,
    epoch: u64,
    key_access_revision: u64,
) {
    let realm_id = effective_scope.effective_scope_key().unwrap().to_string();
    let genesis_ref =
        arkret_sdk::EventId::new("ak:event:AZEvldDJcWI9IRHqP2BMibDDfc59Ax_LwrbsrQmeD6Ml").unwrap();
    let entry = serde_json::json!({
        "selector": {"kind": "mls_group", "scope_ref": effective_scope},
        "revision": {
            "commit_id": arkret_wire::StreamCommitId::from_digest([0x31; 32]),
            "stream_position": 1,
        },
        "value": {
            "effective_scope": effective_scope,
            "genesis_event_id": genesis_ref,
            "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "current_mls_commit_event_id": genesis_ref,
            "epoch": (epoch).to_string(),
            "current_key_access_revision": (key_access_revision).to_string(),
            "covered_key_access_revision": (key_access_revision).to_string(),
            "public_tree_ref": arkret_sdk::BlobRef::from_sha256([0xaa; 32]),
        },
    });
    let entry: arkret_wire::CurrentState = serde_json::from_value(entry).unwrap();
    install_current_entries(state, &realm_id, vec![entry]);
}

/// Install a complete typed membership cut, replacing its previous member rows.
pub(crate) fn install_complete_joined_members(
    state: &mut crate::state::LocalStateStore,
    realm_id: &str,
    members: Vec<arkret_sdk::ActorId>,
) {
    let mut entries = state
        .realm_current_view_entries(realm_id)
        .unwrap_or_default();
    complete_mls_realm(&mut entries);
    entries.retain(|entry| {
        !matches!(
            entry,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MemberState { .. },
                ..
            }
        )
    });
    for actor_id in members {
        entries.push(arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::MemberState { actor_id },
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_wire::StreamCommitId::from_digest([0x32; 32]),
                stream_position: 2,
            },
            value: serde_json::to_value(arkret_wire::MemberStateValue {
                membership: arkret_wire::MembershipState::Join,
            })
            .unwrap(),
        });
    }
    state
        .install_current_product_view(
            crate::current_projection::RealmCurrentView::new(realm_id, entries, true).unwrap(),
        )
        .unwrap();
}

/// Merge typed current rows into the store's installed product view of
/// `realm_id`, replacing any row with the same selector. This is the view the
/// sync engine installs from the durable current index.
pub(crate) fn install_current_entries(
    state: &mut crate::state::LocalStateStore,
    realm_id: &str,
    rows: Vec<arkret_wire::CurrentState>,
) {
    let selector = |entry: &arkret_wire::CurrentState| match entry {
        arkret_wire::CurrentState::Value { selector, .. } => selector.clone(),
    };
    let mut entries = state
        .realm_current_view_entries(realm_id)
        .unwrap_or_default();
    for row in rows {
        entries.retain(|existing| selector(existing) != selector(&row));
        entries.push(row);
    }
    if entries.iter().any(|entry| {
        matches!(
            entry,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MlsGroup { .. },
                ..
            }
        )
    }) {
        complete_mls_realm(&mut entries);
    }
    state
        .install_current_product_view(
            crate::current_projection::RealmCurrentView::new(realm_id, entries, true).unwrap(),
        )
        .unwrap();
}

/// Complete SDK envelope for classification tests; not a signed restore proof.
pub(crate) fn key_backup_summary_fixture(body: &serde_json::Value) -> arkret_sdk::KeyBackupSummary {
    let backup: arkret_sdk::KeyBackup = serde_json::from_value(body.clone()).unwrap();
    arkret_sdk::KeyBackupSummary {
        backup_id: backup.backup_id,
        actor_id: backup.actor_id,
        device_id: backup.device_id,
        backup_kind: backup.backup_kind,
        backup_version: arkret_sdk::NonEmptyString::new(backup.backup_version).unwrap(),
        series_id: backup.series_id,
        series_sequence: backup.series_sequence,
        supersedes_id: backup.supersedes_id,
        supersedes_digest: backup.supersedes_digest,
        expires_at: backup.expires_at,
        created_at: backup.created_at,
        updated_at: backup.updated_at,
        ciphertext_digest: backup.ciphertext_digest,
        encryption: arkret_sdk::KeyBackupSummaryEncryption {
            recipient_method: backup.encryption.recipient_method,
            recipient_key_ref: backup.encryption.recipient_key_ref,
        },
        retention: backup.retention,
        contents: backup.contents,
        replaced_by_backup_id: None,
    }
}

pub(crate) fn key_backup_envelope_fixture(
    sequence: u64,
    series: &str,
    item_kind: &str,
    recipient_method: &str,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "backup_id": format!("ak:backup:0196419b-0000-7000-8000-00000000003{sequence}"),
        "actor_id": {
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:web:alice.example",
                "station_id": "ak:did_core:web:station.example"
            }
        },
        "backup_version": "kb_test_v1",
        "series_id": series,
        "series_sequence": sequence,
        "created_at": format!("2026-05-{:02}T00:00:00.000Z", sequence + 1),
        "contents": [{"item_kind": item_kind, "secret_key": "test_secret"}],
        "ciphertext": "AA",
        "signature_proof": {
            "device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
            "verification_method": "did:web:alice.example#device",
            "signature_algorithm": "Ed25519",
            "signature": "AA",
            "device_authorize_event_id": "ak:event:AcIMom-0qqAXx_hmDJfxxaUJb_oJ64S3ARW1-WKFDCoD"
        }
    });
    value["encryption"] = match recipient_method {
        "secret_storage_key" => serde_json::json!({
            "recipient_kind": recipient_method,
            "recipient_key_ref": "local-test-key",
            "aead": {"name": "chacha20_poly1305", "nonce": arkret_canonical::base64url_encode(&[1; 12])}
        }),
        "passphrase_kdf" => serde_json::json!({
            "recipient_kind": recipient_method,
            "kdf": {
                "name": "argon2id",
                "salt": arkret_canonical::base64url_encode(&[2; 16]),
                "parameters": {"memory_kib": 65536, "iterations": 3, "parallelism": 1}
            },
            "key_commitment": arkret_canonical::sha256_digest(&[3; 32]),
            "aead": {
                "name": "xchacha20_poly1305",
                "nonce": arkret_canonical::base64url_encode(&[4; 24]),
                "nonce_salt": arkret_canonical::base64url_encode(&[5; 16])
            }
        }),
        "recovery_public_key" => {
            value["recovery_policy_ref"] = serde_json::json!({
                "policy_id": "ak:policy:01964137-0000-7000-8000-0000000000a1",
                "policy_revision": 1
            });
            serde_json::json!({
                "recipient_kind": recipient_method,
                "recipient_key_ref": "did:web:alice.example#recovery",
                "aead": {"name": "chacha20_poly1305", "enc": arkret_canonical::base64url_encode(&[6; 32])}
            })
        }
        _ => panic!("unsupported backup fixture recipient: {recipient_method}"),
    };
    if let Some(previous) = sequence.checked_sub(1) {
        let prior: arkret_sdk::KeyBackup = serde_json::from_value(key_backup_envelope_fixture(
            previous,
            series,
            item_kind,
            recipient_method,
        ))
        .unwrap();
        value["supersedes_id"] = serde_json::json!(prior.backup_id);
        value["supersedes_digest"] =
            serde_json::json!(garth::mls::backup_series::series_supersedes_digest(&prior).unwrap());
    }
    if item_kind == "mls_account_secret" {
        value["contents"][0]["key_ref"] = serde_json::json!(
            arkret_models_crypto::core_item_key_ref_mls_account_secret(&[7; 32])
        );
    }
    let backup: arkret_sdk::KeyBackup =
        serde_json::from_value(value).expect("complete SDK backup envelope fixture");
    serde_json::to_value(backup).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_accepts_both_principal_id_forms() {
        let from_core = authority("ak:did_core:web:alice.example");
        let from_did = authority("did:web:alice.example");
        assert_eq!(from_core, from_did);
        assert_eq!(from_core.station_id.as_str(), STATION_ID);
    }

    #[test]
    fn station_split_produces_distinct_accounts() {
        let local = authority("ak:did_core:web:alice.example");
        let remote = authority_at_station("ak:did_core:web:alice.example", SERVER_STATION_ID);
        assert_ne!(local, remote);
        assert_eq!(local.principal_id, remote.principal_id);
    }
}

pub(crate) fn realm_settings() -> serde_json::Value {
    serde_json::json!({"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}})
}
