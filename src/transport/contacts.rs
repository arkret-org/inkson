use arkret_sdk::contact_operations::{
    ContactOperationRequestBody, ContactOperationResponseBody, ContactPeer,
    ContactPrestateRequestBody, ContactPrestateResponseBody, ContactPrestateState, ContactScope,
};

use super::auth::AuthoringSessionFence;

pub(crate) mod pending;
#[cfg(test)]
mod tests;

pub(crate) const DEFAULT_CONTACT_SCOPE_NAMES: [&str; 5] = [
    "invite",
    "direct_message",
    "voice_call",
    "video_call",
    "presence",
];

/// The only retry material. Event id, original signature and private
/// introduction must survive an unknown transport outcome unchanged.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenContact {
    signed_event: arkret_sdk::Event,
    introduction_evidence: Option<arkret_sdk::ContactIntroductionEvidence>,
}

pub(super) enum ContactCommand {
    Request {
        scopes: Vec<ContactScope>,
        message: Option<String>,
        introduction: Box<arkret_sdk::ContactIntroductionEvidence>,
    },
    Respond {
        request: arkret_sdk::EventId,
        accept: bool,
    },
    Update(Vec<ContactScope>),
    Tombstone,
}

struct Direction {
    version: u64,
    predecessor: Option<arkret_sdk::EventId>,
    first: Option<arkret_sdk::Hash>,
}

fn canonical_scopes(mut scopes: Vec<ContactScope>) -> Vec<ContactScope> {
    scopes.sort();
    scopes.dedup();
    scopes
}

fn direction(prestate: &ContactPrestateResponseBody) -> anyhow::Result<Direction> {
    use ContactPrestateState as State;
    let active = prestate.active_relationship.as_ref();
    let closed = prestate.closed_fact.as_ref();
    anyhow::ensure!(
        active.is_some() == matches!(prestate.state, State::Active)
            && closed.is_some() == matches!(prestate.state, State::Closed),
        "inconsistent Contact prestate"
    );
    let Some(head) = &prestate.own_direction_head else {
        anyhow::ensure!(
            matches!(prestate.state, State::NeverWritten),
            "missing own Contact head"
        );
        return Ok(Direction {
            version: 1,
            predecessor: None,
            first: None,
        });
    };
    anyhow::ensure!(
        !matches!(prestate.state, State::NeverWritten)
            && (1..9_007_199_254_740_991).contains(&head.version),
        "invalid Contact head"
    );
    if let Some(active) = active {
        anyhow::ensure!(
            head.first_round_id.as_ref() == Some(&active.first_round_id)
                && head.current_round_id.as_ref() == Some(&active.current_round_id),
            "active Contact differs from its direction head"
        );
    }
    if let Some(closed) = closed {
        anyhow::ensure!(
            closed.first_round_id == head.first_round_id,
            "closed Contact changed its first identity"
        );
    }
    Ok(Direction {
        version: head.version + 1,
        predecessor: Some(head.head_event_id.clone()),
        first: head.first_round_id.clone(),
    })
}

pub(super) async fn submit_command(
    http: &arkret_sdk::http_client::Client,
    pending: &pending::PendingOperation,
    peer: ContactPeer,
    command: ContactCommand,
) -> anyhow::Result<ContactOperationResponseBody> {
    use arkret_sdk::contact_operations::{
        ContactRound, ContactScopeUpdatePayload, ContactScopeUpdateSchema,
    };
    use arkret_sdk::event_spec;
    pending.fence.check()?;
    let submitter = crate::app::runtime_adapter::event_submitter(http.clone());
    let account = submitter.authority()?.clone();
    let principal = super::account::current_principal_for_authority(http, &account).await?;
    let trust_domain_id = submitter.service_describe().await?.trust_domain;
    let query = ContactPrestateRequestBody {
        trust_domain: trust_domain_id.clone(),
        peer: peer.clone(),
    };
    let state = http.contact_prestate(&query).await?;
    pending.fence.check()?;
    state.validate_for_request(&query)?;
    anyhow::ensure!(
        state.trust_domain == trust_domain_id && state.peer == peer,
        "Contact prestate changed the domain or peer"
    );
    let Direction {
        version,
        predecessor: predecessor_event_ref,
        first: initial_contact_round_id,
    } = direction(&state)?;
    macro_rules! intent {
        ($spec:ty, $payload:expr) => {
            crate::operation::TypedOperationBuilder::new_for_station::<$spec>(
                principal.principal_control_realm_id.as_str(),
                account.principal_id.as_str(),
                account.station_id.clone(),
                $payload,
            )
            .build_sdk_event("inkson")?
            .into_intent()
        };
    }
    let mut introduction_evidence = None;
    let draft = match command {
        ContactCommand::Request {
            scopes,
            message,
            introduction,
        } => {
            anyhow::ensure!(
                state.active_relationship.is_none() && state.inbound_pending_request.is_none(),
                "Contact request conflicts with existing relationship or inbound request"
            );
            let introduction_evidence_digest =
                arkret_sdk::Hash::new(arkret_sdk::canonical::domain_prefixed_canonical_sha256(
                    "ak.contact.introduction-evidence.v1",
                    &introduction,
                )?)?;
            introduction_evidence = Some(*introduction);
            intent!(
                event_spec::ContactRequested,
                arkret_sdk::ContactRequestedPayload {
                    trust_domain_id,
                    initial_contact_round_id,
                    version,
                    predecessor_event_ref,
                    peer,
                    granted_to_peer_scopes: scopes,
                    introduction_evidence_digest,
                    message,
                }
            )
        }
        ContactCommand::Respond { request, accept } => {
            let incoming = state
                .inbound_pending_request
                .ok_or_else(|| anyhow::anyhow!("Contact has no pending request"))?;
            anyhow::ensure!(
                incoming.request_event_id == request && state.active_relationship.is_none(),
                "pending Contact request changed"
            );
            let digest = incoming.acceptance_receipt_digest;
            if accept {
                let mut pair = [
                    arkret_sdk::ActorId::account(account.clone()),
                    peer.contact_actor_id(),
                ];
                if arkret_sdk::canonical::canonical_json_bytes(&pair[0])?
                    > arkret_sdk::canonical::canonical_json_bytes(&pair[1])?
                {
                    pair.swap(0, 1);
                }
                let round = ContactRound::Normal {
                    sorted_pair_member_ids: pair,
                    request_event_ref: request.clone(),
                    request_acceptance_receipt_digest: digest.clone(),
                };
                round.validate_canonical_order()?;
                let contact_round_id = round.compute_id()?;
                intent!(
                    event_spec::ContactAccepted,
                    arkret_sdk::ContactAcceptedPayload {
                        trust_domain_id,
                        initial_contact_round_id,
                        version,
                        predecessor_event_ref,
                        peer,
                        contact_round_id,
                        request_event_ref: request,
                        request_acceptance_receipt_digest: digest,
                        granted_to_peer_scopes: default_contact_scopes(),
                    }
                )
            } else {
                intent!(
                    event_spec::ContactRejected,
                    arkret_sdk::ContactRejectedPayload {
                        trust_domain_id,
                        initial_contact_round_id,
                        version,
                        predecessor_event_ref,
                        peer,
                        request_event_ref: request,
                        request_acceptance_receipt_digest: digest,
                        reason: None,
                    }
                )
            }
        }
        ContactCommand::Update(scopes) => {
            let active = state.active_relationship.ok_or_else(|| {
                anyhow::anyhow!("Contact scope update needs an active relationship")
            })?;
            let scopes = canonical_scopes(scopes);
            intent!(
                event_spec::ContactScopeUpdate,
                ContactScopeUpdatePayload {
                    schema: ContactScopeUpdateSchema::V1,
                    trust_domain_id,
                    initial_contact_round_id: active.first_round_id,
                    peer,
                    contact_round_id: active.current_round_id,
                    version,
                    predecessor_event_ref: predecessor_event_ref
                        .ok_or_else(|| anyhow::anyhow!("missing scope predecessor"))?,
                    granted_to_peer_scopes: scopes,
                }
            )
        }
        ContactCommand::Tombstone => {
            let active = state.active_relationship.ok_or_else(|| {
                anyhow::anyhow!("Contact tombstone needs an established relationship")
            })?;
            intent!(
                event_spec::ContactTombstone,
                arkret_sdk::ContactTombstonedPayload {
                    trust_domain_id,
                    initial_contact_round_id: active.first_round_id,
                    peer,
                    contact_round_id: active.current_round_id,
                    version,
                    predecessor_event_ref: predecessor_event_ref
                        .ok_or_else(|| anyhow::anyhow!("missing tombstone predecessor"))?,
                    reason: None,
                }
            )
        }
    };
    pending.fence.check()?;
    let mut signed = submitter.author_independent_events(vec![draft]).await?;
    anyhow::ensure!(
        signed.len() == 1,
        "Contact authoring must return one signed event"
    );
    let signed_event = signed.remove(0).into_event();
    let mut context = freeze_contact_commit_context(&signed_event)?;
    anyhow::ensure!(
        context.control_realm == principal.principal_control_realm_id
            && context.actor_id.as_account_id() == Some(&account),
        "Contact signed under a different principal"
    );
    let frozen = FrozenContact {
        signed_event,
        introduction_evidence,
    };
    let journal = pending.stage(&mut context, &frozen).await?;
    let outcome = run_contact_commit(http, context, &frozen).await?;
    pending.fence.check()?;
    journal.clear().await?;
    Ok(outcome)
}

pub(crate) fn default_contact_scopes() -> Vec<ContactScope> {
    vec![
        ContactScope::Invite,
        ContactScope::DirectMessage,
        ContactScope::VoiceCall,
        ContactScope::VideoCall,
        ContactScope::Presence,
    ]
}

#[cfg(test)]
mod default_scope_tests {
    #[test]
    fn ordinary_contacts_grant_all_five_permissions_in_canonical_order() {
        let scopes = super::default_contact_scopes();
        assert_eq!(
            serde_json::to_value(&scopes).unwrap(),
            serde_json::json!([
                "invite",
                "direct_message",
                "voice_call",
                "video_call",
                "presence"
            ])
        );
        assert!(scopes.windows(2).all(|pair| pair[0] < pair[1]));
    }
}

pub(crate) struct ContactCommitContext {
    actor_id: arkret_sdk::ActorId,
    control_realm: arkret_sdk::RealmId,
    fence: AuthoringSessionFence,
    journal: Option<pending::Journal>,
}

pub(crate) fn freeze_contact_commit_context(
    principal_event: &arkret_sdk::Event,
) -> anyhow::Result<ContactCommitContext> {
    let fence = AuthoringSessionFence::capture()?;
    let signer = &fence.signer;
    let principal = arkret_sdk::Did::new(signer.signer_did().to_owned())?;
    let principal_id = arkret_sdk::project_did_to_core_id(&principal)?;
    let actor_id = contact_commit_actor(&principal_event.actor_id, &principal_id)?;
    let control_realm = principal_event.require_realm_id()?;
    Ok(ContactCommitContext {
        actor_id,
        control_realm,
        fence,
        journal: None,
    })
}

fn contact_commit_actor(
    actor_id: &arkret_sdk::ActorId,
    signer_principal: &arkret_sdk::DidCoreId,
) -> anyhow::Result<arkret_sdk::ActorId> {
    let account = actor_id
        .as_account_id()
        .ok_or_else(|| anyhow::anyhow!("Contact commit requires an account Event actor"))?;
    if &account.principal_id != signer_principal {
        anyhow::bail!("Contact Event actor does not match the active signer");
    }
    // First enrollment runs before app connect. The signed Event already
    // supplies the exact AccountId; no ambient Station may replace it.
    Ok(actor_id.clone())
}

#[cfg(test)]
mod contact_commit_actor_tests {
    #[test]
    fn successor_preserves_the_signed_account_before_app_connect() {
        let principal = arkret_sdk::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let station = arkret_sdk::DidCoreId::new("ak:did_core:web:enrollment.example").unwrap();
        let actor =
            arkret_sdk::ActorId::account(arkret_sdk::AccountId::new(principal.clone(), station));
        assert_eq!(
            super::contact_commit_actor(&actor, &principal).unwrap(),
            actor
        );
        let other = arkret_sdk::DidCoreId::new("ak:did_core:web:bob.example").unwrap();
        assert!(super::contact_commit_actor(&actor, &other).is_err());
    }
}

fn contact_commit_is_unconfirmed(error: &arkret_sdk::http_client::Error) -> bool {
    matches!(error, arkret_sdk::http_client::Error::Http(_))
        || matches!(error, arkret_sdk::http_client::Error::Api { status: 503, .. }
            if error.error_code() == Some(arkret_sdk::ErrorCode::TemporarilyUnavailable))
}

async fn run_contact_commit(
    http: &arkret_sdk::http_client::Client,
    context: ContactCommitContext,
    commit: &FrozenContact,
) -> anyhow::Result<ContactOperationResponseBody> {
    let fence = context.fence.clone();
    anyhow::ensure!(
        commit.signed_event.actor_id == context.actor_id
            && commit.signed_event.require_realm_id()? == context.control_realm,
        "Contact Event differs from the frozen account/Realm"
    );
    let producer = context
        .fence
        .signer
        .publication_context(&context.actor_id)?;
    use arkret_sdk::contact_operations::{
        ContactAcceptRequestBody, ContactRejectRequestBody, ContactScopeUpdateRequestBody,
        ContactTombstoneRequestBody,
    };
    macro_rules! send {
        ($method:ident, $request:expr) => {{
            let verified =
                arkret_sdk::VerifiedSubmission::verify($request, |_| Ok(producer.clone()))?;
            drive_contact_commit(
                || fence.check(),
                || http.$method(&verified),
                |outcome| {
                    validate_contact_commit_outcome(outcome, &commit.signed_event, &fence.signer)
                },
            )
            .await
        }};
    }
    local_contact_producer(&commit.signed_event, &fence.signer)?;
    let signed_event = commit.signed_event.clone();
    anyhow::ensure!(
        signed_event.kind == arkret_sdk::EventKind::ContactRequested
            || commit.introduction_evidence.is_none(),
        "unexpected Contact introduction material"
    );
    let result = match signed_event.kind {
        arkret_sdk::EventKind::ContactRequested => send!(
            contacts_request,
            ContactOperationRequestBody {
                signed_event,
                introduction_evidence: commit.introduction_evidence.clone()
            }
        ),
        arkret_sdk::EventKind::ContactAccepted => {
            send!(contacts_respond, ContactAcceptRequestBody { signed_event })
        }
        arkret_sdk::EventKind::ContactRejected => {
            send!(contacts_reject, ContactRejectRequestBody { signed_event })
        }
        arkret_sdk::EventKind::ContactScopeUpdate => send!(
            contacts_scope_update,
            ContactScopeUpdateRequestBody { signed_event }
        ),
        arkret_sdk::EventKind::ContactTombstone => send!(
            contacts_tombstone,
            ContactTombstoneRequestBody { signed_event }
        ),
        _ => anyhow::bail!("unexpected Contact command"),
    };
    if let Err(error) = &result
        && let Some(transport) = error.downcast_ref::<arkret_sdk::http_client::Error>()
        && matches!(transport, arkret_sdk::http_client::Error::Api { .. })
        && !contact_commit_is_unconfirmed(transport)
    {
        fence.check()?;
        if let Some(journal) = &context.journal {
            journal.clear().await?;
        }
    }
    result
}

async fn drive_contact_commit<F, Fut>(
    check_session: impl Fn() -> anyhow::Result<()>,
    mut submit: F,
    validate: impl Fn(&ContactOperationResponseBody) -> anyhow::Result<()>,
) -> anyhow::Result<ContactOperationResponseBody>
where
    F: FnMut() -> Fut,
    Fut:
        std::future::Future<Output = arkret_sdk::http_client::Result<ContactOperationResponseBody>>,
{
    check_session()?;
    let mut initial = submit().await;
    check_session()?;
    if matches!(&initial, Err(error) if contact_commit_is_unconfirmed(error)) {
        // The governance Station owns StreamCommit admission. Re-submit only
        // the byte-identical Contact commit; there is no client-side Seal or
        // ControlProposal confirmation plane.
        initial = submit().await;
        check_session()?;
    }
    match initial {
        Ok(outcome) => {
            validate(&outcome)?;
            Ok(outcome)
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_contact_commit_outcome(
    outcome: &ContactOperationResponseBody,
    event: &arkret_sdk::Event,

    signer: &crate::event_signer::InksonEventSigner,
) -> anyhow::Result<()> {
    use arkret_sdk::contact_operations::{
        ContactAcceptedResponseBody as Accepted, ContactOperationKind as Kind,
    };
    let expected = match event.kind.as_str() {
        arkret_wire::event_kind_str::CONTACT_REQUESTED => Kind::Request,
        arkret_wire::event_kind_str::CONTACT_ACCEPTED => Kind::Response,
        arkret_wire::event_kind_str::CONTACT_REJECTED => Kind::Reject,
        arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE => Kind::ScopeUpdate,
        arkret_wire::event_kind_str::CONTACT_TOMBSTONE => Kind::Tombstone,
        _ => anyhow::bail!("Contact commit uses an unregistered Event kind"),
    };
    if let ContactOperationResponseBody::Failed { outcome } = outcome {
        anyhow::ensure!(
            outcome.operation_kind == expected,
            "Contact terminal rejection changed branch"
        );
        return Ok(());
    }
    let ContactOperationResponseBody::Accepted { outcome } = outcome else {
        anyhow::bail!("unexpected Contact outcome");
    };
    local_contact_producer(event, signer)?;
    let (kind, head) = match outcome {
        Accepted::Request { .. } => (Kind::Request, None),
        Accepted::Reject { .. } => (Kind::Reject, None),
        Accepted::Response {
            head_event_id,
            version,
            ..
        } => (Kind::Response, Some((head_event_id, version))),
        Accepted::ScopeUpdate {
            head_event_id,
            version,
        } => (Kind::ScopeUpdate, Some((head_event_id, version))),
        Accepted::Tombstone {
            head_event_id,
            version,
        } => (Kind::Tombstone, Some((head_event_id, version))),
    };
    anyhow::ensure!(kind == expected, "Contact result changed operation branch");
    if let Some((head, version)) = head {
        anyhow::ensure!(
            head == &event.event_id
                && event
                    .payload
                    .get("version")
                    .and_then(serde_json::Value::as_u64)
                    == Some(*version),
            "Contact result changed the signed head or direction version"
        );
    }
    Ok(())
}

/// Bind the server-trusted result to the original locally authored Event.
/// The frozen signer is a local input, never obtained from the response or an
/// online directory. The enclosing session fence also protects resumed intents.
fn local_contact_producer(
    event: &arkret_sdk::Event,
    signer: &crate::event_signer::InksonEventSigner,
) -> anyhow::Result<(arkret_sdk::DidUrl, arkret_sdk::Base64UrlString)> {
    let Some(proof) = event.producer_proof.as_ref() else {
        anyhow::bail!("Contact Event must retain its unique original producer proof");
    };
    let method = signer.verification_method_for_sdk_event(event)?;
    anyhow::ensure!(
        proof.verification_method == method,
        "Contact Event proof differs from the frozen local signer"
    );
    event.validate_proof_bindings_with_digest_suite(
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    let key = arkret_sdk::Base64UrlString::new(
        signer
            .public_key_base64url()
            .ok_or_else(|| anyhow::anyhow!("Contact signer has no local Ed25519 public key"))?,
    )
    .map_err(anyhow::Error::msg)?;
    let producer =
        arkret_sdk::contact_operations::ContactProducerSigner::direct(method.clone(), key.clone())?;
    arkret_signatures::proof::verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &arkret_sdk::canonical::canonical_json_bytes(&event.digest_payload()?)?,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: producer.public_key_bytes()?.to_vec(),
        },
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    Ok((method, key))
}

pub(crate) fn require_contact_success(outcome: ContactOperationResponseBody) -> anyhow::Result<()> {
    successful_contact_request(outcome).map(|_| ())
}

fn successful_contact_request(
    outcome: ContactOperationResponseBody,
) -> anyhow::Result<ContactOperationResponseBody> {
    match outcome {
        accepted @ ContactOperationResponseBody::Accepted { .. } => Ok(accepted),
        ContactOperationResponseBody::Failed { outcome } => {
            anyhow::bail!("Contact operation failed: {:?}", outcome.reason_code)
        }
    }
}

fn contact_scope(scope: &str) -> anyhow::Result<ContactScope> {
    match scope.trim() {
        "invite" => Ok(ContactScope::Invite),
        "direct_message" => Ok(ContactScope::DirectMessage),
        "voice_call" => Ok(ContactScope::VoiceCall),
        "video_call" => Ok(ContactScope::VideoCall),
        "presence" => Ok(ContactScope::Presence),
        other => anyhow::bail!("unsupported Contact scope `{other}`"),
    }
}

impl crate::transport::TransportClient {
    pub async fn request_contact(
        &self,
        target: &str,
    ) -> anyhow::Result<ContactOperationResponseBody> {
        self.request_contact_scoped(target, "direct_message").await
    }

    pub async fn request_contact_scoped(
        &self,
        target: &str,
        scope: &str,
    ) -> anyhow::Result<ContactOperationResponseBody> {
        self.request_contact_with_message(target, &[scope.to_owned()], None)
            .await
    }

    /// Execute the authenticated prestate lookup, signature and single-submit
    /// ceremony. The UI's contact-request surface is explicitly human-only;
    /// Agent contacts require their controller binding and therefore need a
    /// separate typed UX instead of guessing from a DID string.
    pub async fn request_contact_with_message(
        &self,
        target: &str,
        scopes: &[String],
        message: Option<&str>,
    ) -> anyhow::Result<ContactOperationResponseBody> {
        let session = AuthoringSessionFence::capture()?;
        let mut granted_to_peer_scopes = scopes
            .iter()
            .map(|scope| contact_scope(scope))
            .collect::<anyhow::Result<Vec<_>>>()?;
        granted_to_peer_scopes.sort();
        granted_to_peer_scopes.dedup();
        if granted_to_peer_scopes.is_empty() {
            anyhow::bail!("at least one Contact scope is required");
        }
        let http = self.sdk_http_client()?;
        if let Some(text) = message {
            anyhow::ensure!(
                (1..=2000).contains(&text.chars().count()),
                "contact message must contain 1–2000 Unicode code points"
            );
        }
        let pending = pending::PendingOperation::begin(Some(serde_json::json!([
            "request",
            target.trim(),
            granted_to_peer_scopes,
            message
        ])))
        .await?;
        if let Some(outcome) = pending.resume(&http).await? {
            return successful_contact_request(outcome);
        }
        let addressing = self.contact_request_addressing(target).await?;
        session.check()?;
        successful_contact_request(
            submit_command(
                &http,
                &pending,
                ContactPeer::Human {
                    account_id: addressing.target,
                },
                ContactCommand::Request {
                    scopes: granted_to_peer_scopes,
                    message: message.map(ToOwned::to_owned),
                    introduction: Box::new(addressing.introduction_evidence),
                },
            )
            .await?,
        )
    }
}
