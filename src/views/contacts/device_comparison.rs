//! Explicit independent-channel exchange for a single two-Human Direct.
//! Challenge state is intentionally volatile: reload or a lost clock cancels it.
mod introduction;
use anyhow::{Context as _, Result, ensure};
use arkret_models_collaboration::contact_trust::{
    ContactComparison, ContactComparisonCore as Core, ContactVerificationDevice as Device,
    ContactVerificationRequest as Request,
};
use arkret_wire::Base64UrlString;

use super::*;
use crate::identity::device_directory as directory;

#[derive(Clone, Copy)]
enum Action {
    Device,
    Start,
    Confirm,
    Ask,
    Introduce,
    Countersign,
    Return,
    Receive,
}

enum Step {
    AwaitIntroduction(Request),
    Introducing(arkret_models_collaboration::contact_trust::ContactIntroductionCore),
    Request(Request),
    Respond(Core),
    Finish(Core),
}
struct Pending {
    created: arkret_canonical::Timestamp,
    tick: web_time::Instant,
    step: Step,
}

fn decode<T: serde::de::DeserializeOwned + serde::Serialize>(input: &str) -> Result<T> {
    ensure!(input.len() <= 16 * 1024, "comparison input too large");
    let value: T = arkret_sdk::canonical::from_canonical_json_str(input)?;
    ensure!(
        crate::canonical::canonical_json_string(&value)? == input,
        "expected canonical comparison input"
    );
    Ok(value)
}

fn challenge() -> Result<Base64UrlString> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("challenge unavailable"))?;
    Base64UrlString::new(arkret_sdk::base64url_encode(bytes)).map_err(anyhow::Error::msg)
}

async fn check_device(http: &arkret_sdk::http_client::Client, device: &Device) -> Result<()> {
    device.validate()?;
    let outcome =
        crate::transport::keys::query_keys(http, &device.account_id, device.device_id.as_str())
            .await?;
    let row = outcome
        .devices_for(&device.account_id)
        .and_then(|rows| rows.get(&device.device_id))
        .context("unavailable device")?;
    let generation = outcome
        .generation_for(&device.account_id)
        .context("missing generation")?;
    ensure!(
        row.is_usable_in_generation(Some(generation)),
        "inactive generation"
    );
    let projection = directory::validate_self_device_row(row)?;
    let now = crate::clock::now_utc();
    let key =
        directory::public_key_from_directory_value(projection.device_signing_key_did.as_str())
            .context("missing signing key")?;
    ensure!(
        directory::projection_observation_is_fresh(projection, now)
            && directory::projection_authorization_window_contains(projection, now)
            && projection.device_authorize_event_id == device.device_authorize_event_id
            && projection.authorized_device_generation == device.authorized_device_generation
            && arkret_sdk::base64url_encode(key.ed25519_bytes()?)
                == device.public_key_base64url.as_str(),
        "device changed"
    );
    Ok(())
}

struct Exchange {
    local: Device,
    peer: arkret_sdk::AccountId,
    realm: arkret_sdk::RealmId,
    round: arkret_sdk::Hash,
    signer: std::sync::Arc<crate::event_signer::InksonEventSigner>,
}

impl Exchange {
    async fn current(
        http: &arkret_sdk::http_client::Client,
        ctx: &Rc<InksonContext>,
        initial: &ContactView,
    ) -> Result<Self> {
        let active = ctx.active_account.get_untracked().context("signed out")?;
        let signer = crate::event_signer::active_signer().context("missing device signer")?;
        let current = http
            .contacts_list()
            .await?
            .contacts
            .into_iter()
            .find(|row| row.peer == initial.peer)
            .context("missing current contact")?;
        let arkret_sdk::contact_operations::ContactPeer::Human { account_id: peer } = &current.peer
        else {
            anyhow::bail!("human contact required")
        };
        let direct = current.direct_conversation.as_ref().context("no Direct")?;
        let next = current
            .next_prepare_input
            .as_ref()
            .context("no current contact round")?;
        ensure!(
            current.state == arkret_sdk::ContactState::Accepted
                && current.peer
                    != arkret_sdk::contact_operations::ContactPeer::Human {
                        account_id: active.authority.clone()
                    }
                && direct.state
                    == arkret_sdk::contact_operations::DirectConversationSummaryState::Found
                && current.direct_conversation == initial.direct_conversation
                && initial
                    .next_prepare_input
                    .as_ref()
                    .is_some_and(|known| known.contact_round_digest == next.contact_round_digest)
                && ctx.state_store.read(|store| store
                    .direct_conversation_peer(direct.realm_id.as_str())
                    .as_ref()
                    == Some(&current.peer)),
            "contact changed"
        );
        let local = directory::authenticated_device_authoring_authority(
            http,
            &active.authority,
            &active.device_id,
            &signer,
        )
        .await?
        .context("inactive local authorization")?;
        let local = Device {
            account_id: active.authority,
            device_id: active.device_id,
            verification_method: arkret_wire::DidUrl::new(signer.verification_method().to_owned())
                .map_err(anyhow::Error::msg)?,
            public_key_base64url: Base64UrlString::new(
                signer
                    .public_key_base64url()
                    .context("missing public key")?,
            )
            .map_err(anyhow::Error::msg)?,
            device_authorize_event_id: local.device_projection.device_authorize_event_id,
            authorized_device_generation: local.device_projection.authorized_device_generation,
        };
        local.validate()?;
        Ok(Self {
            local,
            peer: peer.clone(),
            realm: direct.realm_id.clone(),
            round: next.contact_round_digest.clone(),
            signer,
        })
    }

    fn bind(
        &self,
        request: &Request,
        reader: bool,
        created: arkret_canonical::Timestamp,
    ) -> Result<()> {
        request.validate_at(created, crate::clock::now_utc())?;
        let (me, other) = if reader {
            (&request.reader, &request.peer)
        } else {
            (&request.peer, &request.reader)
        };
        ensure!(
            request.realm_id == self.realm
                && request.contact_round_digest == self.round
                && me == &self.local
                && other.account_id == self.peer,
            "challenge context changed"
        );
        Ok(())
    }

    fn sign(&self, bytes: Vec<u8>) -> Result<Base64UrlString> {
        Base64UrlString::new(arkret_sdk::base64url_encode(self.signer.sign_raw(&bytes)?))
            .map_err(anyhow::Error::msg)
    }
}

async fn advance(
    http: &arkret_sdk::http_client::Client,
    ctx: &Rc<InksonContext>,
    stamp: &ContactSessionStamp,
    initial: &ContactView,
    action: Action,
    input: &str,
    pending: Option<Pending>,
) -> Result<(Option<Pending>, String, &'static str)> {
    stamp.require_current(ctx)?;
    let auth = Exchange::current(http, ctx, initial).await?;
    stamp.require_current(ctx)?;
    if matches!(
        action,
        Action::Ask | Action::Introduce | Action::Countersign | Action::Return | Action::Receive
    ) {
        return introduction::advance_control(http, ctx, stamp, &auth, action, input, pending)
            .await;
    }
    let encode = crate::canonical::canonical_json_string;
    if matches!(action, Action::Device) {
        return Ok((None, encode(&auth.local)?, "contacts.compare.share_device"));
    }
    if matches!(action, Action::Start) {
        let peer: Device = decode(input)?;
        ensure!(peer.account_id == auth.peer, "unexpected contact");
        check_device(http, &peer).await?;
        stamp.require_current(ctx)?;
        let created = crate::clock::now_utc_canonical();
        let request = Request {
            realm_id: auth.realm.clone(),
            contact_round_digest: auth.round.clone(),
            reader: auth.local.clone(),
            peer,
            challenge: challenge()?,
            expires_at: created + jiff::SignedDuration::from_mins(5),
        };
        auth.bind(&request, true, created)?;
        let value = crate::canonical::canonical_json_string(&request)?;
        return Ok((
            Some(Pending {
                created,
                tick: web_time::Instant::now(),
                step: Step::Request(request),
            }),
            value,
            "contacts.compare.share_request",
        ));
    }
    let Some(Pending {
        created,
        tick,
        step,
    }) = pending
    else {
        let request: Request = decode(input)?;
        let created = crate::clock::now_utc_canonical();
        auth.bind(&request, false, created)?;
        check_device(http, &request.reader).await?;
        stamp.require_current(ctx)?;
        let core = Core {
            request,
            peer_challenge: challenge()?,
        };
        core.validate()?;
        let value = crate::canonical::canonical_json_string(&core)?;
        return Ok((
            Some(Pending {
                created,
                tick: web_time::Instant::now(),
                step: Step::Respond(core),
            }),
            value,
            "contacts.compare.share_core",
        ));
    };
    ensure!(
        tick.elapsed() < std::time::Duration::from_secs(300),
        "comparison timed out"
    );
    let (signed, reader) = match step {
        Step::AwaitIntroduction(_) | Step::Introducing(_) => {
            anyhow::bail!("wrong verification purpose")
        }
        Step::Request(request) => {
            let core: Core = decode(input)?;
            ensure!(core.request == request, "request mismatch");
            check_device(http, &request.peer).await?;
            stamp.require_current(ctx)?;
            auth.bind(&request, true, created)?;
            let signature = auth.sign(core.reader_signing_bytes()?)?;
            let value = crate::canonical::canonical_json_string(&signature)?;
            return Ok((
                Some(Pending {
                    created,
                    tick,
                    step: Step::Finish(core),
                }),
                value,
                "contacts.compare.share_signature",
            ));
        }
        Step::Respond(core) => {
            let reader_signature = decode(input)?;
            check_device(http, &core.request.reader).await?;
            stamp.require_current(ctx)?;
            auth.bind(&core.request, false, created)?;
            let peer_signature = auth.sign(core.peer_signing_bytes()?)?;
            (
                ContactComparison {
                    core,
                    reader_signature,
                    peer_signature,
                },
                false,
            )
        }
        Step::Finish(core) => {
            let signed = ContactComparison::from_canonical_bytes(input.as_bytes())?;
            ensure!(signed.core == core, "comparison changed");
            check_device(http, &core.request.peer).await?;
            (signed, true)
        }
    };
    stamp.require_current(ctx)?;
    auth.bind(&signed.core.request, reader, created)?;
    ensure!(
        tick.elapsed() < std::time::Duration::from_secs(300),
        "comparison timed out"
    );
    let value = if reader {
        String::new()
    } else {
        crate::canonical::canonical_json_string(&signed)?
    };
    let barrier = ctx
        .state_store
        .write(|store| store.record_direct_comparison(&auth.local, signed))?;
    barrier.wait().await?;
    stamp.require_current(ctx)?;
    Ok((
        None,
        value,
        if reader {
            "contacts.compare.recorded"
        } else {
            "contacts.compare.return_proof"
        },
    ))
}

pub(super) fn panel(scope: &Scope, ctx: Rc<InksonContext>, contact: ContactView) -> View {
    let pending = Rc::new(std::cell::RefCell::new(None));
    let stamp = ContactSessionStamp::capture(&ctx);
    let text = scope.cage(String::new());
    let busy = scope.cage(false);
    let status = scope.cage(ctx.tr("contacts.compare.instructions"));
    let enabled = scope.bond(move || !busy.get());
    let mut buttons = Vec::new();
    for (act, key) in [
        (Action::Device, "contacts.compare.device"),
        (Action::Start, "contacts.compare.start"),
        (Action::Confirm, "contacts.compare.confirm"),
        (Action::Ask, "contacts.compare.ask"),
        (Action::Introduce, "contacts.compare.introduce"),
        (Action::Countersign, "contacts.compare.countersign"),
        (Action::Return, "contacts.compare.return"),
        (Action::Receive, "contacts.compare.receive"),
    ] {
        let context = ctx.clone();
        let stamp = stamp.clone();
        let contact = contact.clone();
        let pending = pending.clone();
        let owner = scope.downgrade();
        buttons.push(action(
            scope,
            ctx.clone(),
            key,
            key,
            "secondary",
            enabled,
            move || {
                if busy.get_untracked() || !stamp.is_current(&context) {
                    return;
                }
                let input = text.get_untracked();
                let ui = context.clone();
                let row = contact.clone();
                let stamp = stamp.clone();
                let check = stamp.clone();
                let pending = pending.clone();
                let previous = pending.borrow_mut().take();
                busy.revise(|b| *b = true);
                let base = ui.base_url.get_untracked();
                let token = ui.token.get_untracked();
                let worker = ui.clone();
                let Some(scope) = owner.upgrade() else {
                    return;
                };
                let _ = scope.owner().spawn(async move {
                    let result = with_authed_sdk_client(&base, token, |http| async move {
                        advance(&http, &worker, &stamp, &row, act, &input, previous).await
                    })
                    .await;
                    if !check.is_current(&ui) {
                        return;
                    }
                    let (next, value, label) =
                        result.unwrap_or_else(|_| (None, String::new(), "contacts.compare.retry"));
                    *pending.borrow_mut() = next;
                    let _ = text.try_revise(|s| *s = value);
                    let _ = status.try_revise(|s| *s = ui.tr(label));
                    let _ = busy.try_revise(|b| *b = false);
                });
            },
        ));
    }
    stack(
        "contact-device-comparison",
        vec![
            paragraph("muted", status),
            crate::presentation::widgets::reactive(text, |_, data| {
                if data.is_empty() {
                    crate::presentation::widgets::empty()
                } else {
                    crate::components::qr_share_panel::qr_image(
                        &data,
                        crate::i18n::tr("contacts.compare.exchange"),
                        "direct-verification-qr".into(),
                    )
                }
            }),
            field(
                scope,
                ctx,
                "direct-comparison",
                "contacts.compare.exchange",
                text,
                enabled,
                true,
                move |s| text.revise(|value| *value = s),
            ),
            line("actions", buttons),
        ],
    )
}

// A positive verdict belongs only to the authenticated text being displayed.
// A fresh check is required on every use. Nothing is placed on a contact,
// thread, avatar, quote preview or downloaded attachment.
pub(crate) fn revision_check(
    scope: &Scope,
    ctx: Rc<InksonContext>,
    realm: arkret_sdk::RealmId,
    source: arkret_sdk::EventId,
) -> Option<View> {
    if !cfg!(feature = "contact-device-verification") {
        return None;
    }
    let active = ctx.active_account.get_untracked()?;
    let Some(evidence) = ctx
        .state_store
        .read(|store| store.comparison_for_revision(&realm, &source, &active.device_id))
    else {
        return ctx
            .state_store
            .read(|store| store.direct_revision_needs_review(&realm, &source, &active.device_id))
            .then(|| {
                paragraph(
                    "badge warning",
                    ctx.translated(scope, "contacts.compare.revision_review"),
                )
            });
    };
    let introduced = evidence.1.is_some();
    let stamp = ContactSessionStamp::capture(&ctx);
    let busy = scope.cage(false);
    let verdict = scope.cage(None::<(u64, bool)>);
    let app = ctx.clone();
    let initial = stamp.clone();
    let label = scope.bond(move || {
        let revision = app.state_revision.get();
        let current = ContactSessionStamp::read(&app);
        match verdict.get() {
            Some((r, true)) if r == revision && current == initial => app.tr(if introduced {
                "contacts.compare.revision_confirmed"
            } else {
                "contacts.compare.revision_checked"
            }),
            Some(_) => app.tr("contacts.compare.revision_review"),
            None => String::new(),
        }
    });
    let enabled = scope.bond(move || !busy.get());
    let owner = scope.downgrade();
    let check = action(
        scope,
        ctx.clone(),
        "contact-check-revision",
        "contacts.compare.revision",
        "secondary",
        enabled,
        move || {
            if busy.get_untracked() || !stamp.is_current(&ctx) {
                return;
            }
            let Some(scope) = owner.upgrade() else { return };
            let worker = ctx.clone();
            let check = ctx.clone();
            let stamp = stamp.clone();
            let proofs = evidence.clone();
            let realm = realm.clone();
            let source = source.clone();
            let active = active.clone();
            let token = ctx.token.get_untracked();
            let base = ctx.base_url.get_untracked();
            busy.revise(|b| *b = true);
            verdict.revise(|v| *v = None);
            let _ = scope.owner().spawn(async move {
                let result = with_authed_sdk_client(&base, token, |http| async move {
                    let (signed, intro) = &proofs;
                    arkret_signatures::contact_trust::verify_contact_comparison(signed)?;
                    let request = &signed.core.request;
                    let (local, peer) = if request.reader.account_id == active.authority {
                        (&request.reader, &request.peer)
                    } else {
                        (&request.peer, &request.reader)
                    };
                    let peer = if let Some(value) = intro {
                        arkret_signatures::contact_trust::verify_contact_introduction(value)?;
                        let q = &value.core.request;
                        ensure!(
                            q.realm_id == request.realm_id
                                && q.contact_round_digest == request.contact_round_digest
                                && q.reader == *local
                                && q.peer == *peer,
                            "introduction belongs to another comparison"
                        );
                        &value.core.candidate
                    } else {
                        peer
                    };
                    ensure!(
                        local.account_id == active.authority
                            && local.device_id == active.device_id
                            && request.realm_id == realm,
                        "device or realm changed"
                    );
                    let initial = http
                        .contacts_list()
                        .await?
                        .contacts
                        .into_iter()
                        .find(|contact| {
                            contact.peer
                                == arkret_sdk::contact_operations::ContactPeer::Human {
                                    account_id: peer.account_id.clone(),
                                }
                        })
                        .context("contact unavailable")?;
                    check_device(&http, peer).await?;
                    let current = Exchange::current(&http, &worker, &initial).await?;
                    ensure!(
                        current.local == *local
                            && current.peer == peer.account_id
                            && current.realm == realm
                            && current.round == request.contact_round_digest,
                        "comparison changed"
                    );
                    stamp.require_current(&worker)?;
                    let barrier = worker
                        .state_store
                        .read(|store| store.begin_durable_flush())?;
                    barrier.wait().await?;
                    stamp.require_current(&worker)?;
                    ensure!(
                        worker
                            .state_store
                            .read(|store| store.comparison_for_revision(
                                &realm,
                                &source,
                                &active.device_id
                            ))
                            .as_ref()
                            == Some(&proofs),
                        "revision changed"
                    );
                    Ok(())
                })
                .await;
                let _ = verdict.try_revise(|v| {
                    *v = Some((check.state_revision.get_untracked(), result.is_ok()))
                });
                let _ = busy.try_revise(|b| *b = false);
            });
        },
    );
    Some(line(
        "contact-revision-check",
        vec![check, paragraph("badge", label)],
    ))
}
