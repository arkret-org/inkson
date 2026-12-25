//! One-hop replacement, over the independently verified Direct and a local QR exchange.
use arkret_models_collaboration::contact_trust::{
    ContactIntroduction, ContactIntroductionCore, ContactVerification as Control,
    ContactVerificationBlock,
};

use super::*;

async fn send(
    http: &arkret_sdk::http_client::Client,
    ctx: &Rc<InksonContext>,
    auth: &Exchange,
    control: Control,
) -> Result<()> {
    let strand = ctx
        .state_store
        .read(|store| {
            store.direct_message_context(
                auth.realm.as_str(),
                &arkret_sdk::ActorId::account(auth.local.account_id.clone()),
            )
        })
        .context("Direct unavailable")?
        .main_strand_id;
    let api = crate::transport::TransportClient::from_http(
        http.clone(),
        crate::transport::RequestContext::new(""),
    );
    let block = ContactVerificationBlock::new(control);
    let outcome = crate::views::chat::model::send_ordinary_mls_block(
        &api,
        ctx.state_store.handle(),
        &auth.realm,
        &strand,
        &auth.local.account_id,
        &auth.local.device_id,
        arkret_sdk::ContentBlock::try_from(&block)?,
    )
    .await?;
    ensure!(outcome.commit.is_some(), "control is not committed");
    Ok(())
}

fn matches_pair(signed: &ContactComparison, q: &Request) -> bool {
    let previous = &signed.core.request;
    previous.realm_id == q.realm_id
        && previous.contact_round_digest == q.contact_round_digest
        && ((previous.reader == q.reader && previous.peer == q.peer)
            || (previous.reader == q.peer && previous.peer == q.reader))
}

pub(super) async fn advance_control(
    http: &arkret_sdk::http_client::Client,
    ctx: &Rc<InksonContext>,
    stamp: &ContactSessionStamp,
    auth: &Exchange,
    action: Action,
    input: &str,
    pending: Option<Pending>,
) -> Result<(Option<Pending>, String, &'static str)> {
    let now = crate::clock::now_utc_canonical();
    let controls = || {
        ctx.state_store
            .read(|s| s.direct_controls(&auth.realm, &auth.local.device_id))
    };
    let independent = |q: &Request| {
        ctx.state_store
            .read(|s| s.independent_contact_pair(q, &auth.local))
            .context("independent comparison required")
    };
    let pending = || -> Result<Pending> {
        let p = pending.context("missing pending request")?;
        ensure!(
            p.tick.elapsed() < std::time::Duration::from_secs(300),
            "expired"
        );
        Ok(p)
    };
    match action {
        Action::Ask => {
            let peer: Device = decode(input)?;
            let request = Request {
                reader: auth.local.clone(),
                peer,
                realm_id: auth.realm.clone(),
                contact_round_digest: auth.round.clone(),
                challenge: challenge()?,
                expires_at: now + jiff::SignedDuration::from_mins(5),
            };
            auth.bind(&request, true, now)?;
            independent(&request)?;
            check_device(http, &request.peer).await?;
            stamp.require_current(ctx)?;
            let tick = web_time::Instant::now();
            send(http, ctx, auth, Control::Request(request.clone())).await?;
            Ok((
                Some(Pending {
                    created: now,
                    tick,
                    step: Step::AwaitIntroduction(request),
                }),
                String::new(),
                "contacts.compare.wait",
            ))
        }
        Action::Introduce => {
            let candidate: Device = decode(input)?;
            let request = controls()
                .into_iter()
                .find_map(|(_, block, proof)| match block.verification {
                    Control::Request(q)
                        if auth.bind(&q, false, now).is_ok() && matches_pair(&proof, &q) =>
                    {
                        Some(q)
                    }
                    _ => None,
                })
                .context("missing verified encrypted request")?;
            let core = ContactIntroductionCore { request, candidate };
            core.validate()?;
            check_device(http, &core.request.reader).await?;
            check_device(http, &core.candidate).await?;
            stamp.require_current(ctx)?;
            crate::identity::device_pairing::require_local_approval(&auth.local, &core.candidate)?;
            let value = crate::canonical::canonical_json_string(&core)?;
            Ok((
                Some(Pending {
                    created: now,
                    tick: web_time::Instant::now(),
                    step: Step::Introducing(core),
                }),
                value,
                "contacts.compare.scan",
            ))
        }
        Action::Countersign => {
            let core: ContactIntroductionCore = decode(input)?;
            core.validate()?;
            let q = &core.request;
            q.validate_at(now, now)?;
            ensure!(
                core.candidate == auth.local
                    && q.realm_id == auth.realm
                    && q.contact_round_digest == auth.round
                    && q.reader.account_id == auth.peer,
                "wrong candidate or contact"
            );
            check_device(http, &q.peer).await?;
            stamp.require_current(ctx)?;
            let signature = auth.sign(core.candidate_signing_bytes()?)?;
            Ok((
                None,
                crate::canonical::canonical_json_string(&signature)?,
                "contacts.compare.scan_back",
            ))
        }
        Action::Return => {
            let Pending {
                created,
                step: Step::Introducing(core),
                ..
            } = pending()?
            else {
                anyhow::bail!("wrong purpose")
            };
            let candidate_signature = decode(input)?;
            check_device(http, &core.candidate).await?;
            check_device(http, &core.request.reader).await?;
            stamp.require_current(ctx)?;
            auth.bind(&core.request, false, created)?;
            independent(&core.request)?;
            ensure!(
                controls()
                    .iter()
                    .any(|(_, block, proof)| matches_pair(proof, &core.request)
                        && matches!(&block.verification,Control::Request(q) if q==&core.request)),
                "request changed"
            );
            crate::identity::device_pairing::require_local_approval(&auth.local, &core.candidate)?;
            let proof = ContactIntroduction {
                approver_signature: auth.sign(core.approver_signing_bytes()?)?,
                candidate_signature,
                core,
            };
            arkret_signatures::contact_trust::verify_contact_introduction(&proof)?;
            send(http, ctx, auth, Control::Introduction(proof)).await?;
            Ok((None, String::new(), "contacts.compare.sent"))
        }
        Action::Receive => {
            let Pending {
                created,
                step: Step::AwaitIntroduction(request),
                ..
            } = pending()?
            else {
                anyhow::bail!("wrong purpose")
            };
            let (source, proof) = controls()
                .into_iter()
                .find_map(|(id, block, signed)| match block.verification {
                    Control::Introduction(i)
                        if i.core.request == request && matches_pair(&signed, &request) =>
                    {
                        Some((id, i))
                    }
                    _ => None,
                })
                .context("missing verified encrypted response")?;
            arkret_signatures::contact_trust::verify_contact_introduction(&proof)?;
            check_device(http, &request.peer).await?;
            check_device(http, &proof.core.candidate).await?;
            stamp.require_current(ctx)?;
            auth.bind(&request, true, created)?;
            let barrier = ctx
                .state_store
                .write(|store| store.accept_introduction(&auth.local, &request, &source, proof))?;
            barrier.wait().await?;
            stamp.require_current(ctx)?;
            Ok((None, String::new(), "contacts.compare.recorded"))
        }
        _ => anyhow::bail!("unexpected comparison action"),
    }
}
