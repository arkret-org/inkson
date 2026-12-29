//! Authenticated attachments retain source, historical-state and complete-content verification.
use arkret_models_crypto::{EncryptedAttachment, EncryptedAttachmentGroupStateRef};

use super::*;
use crate::attachments::received::{FileDemand, ReadFailure};

// A row can rebuild its body while the timeline catches up. Only an explicit
// file request can bridge an in-flight read. Never reuse a grant or plaintext.
// File downloads consume intent once. Long text remains expanded on remount
// and goes through the same authenticated load again, without a download.
type FileRequest = (
    u64,
    arkret_sdk::EventId,
    arkret_sdk::BlobRef,
    arkret_sdk::ContentBlockKind,
);
struct PendingFile {
    key: FileRequest,
    waiting: bool,
    demand: Option<Rc<FileDemand>>,
}

#[derive(Clone, Default)]
pub(super) struct FileRequests(std::rc::Rc<std::cell::RefCell<Vec<PendingFile>>>);
impl FileRequests {
    fn requested(&self, key: &FileRequest) -> bool {
        self.0.borrow().iter().any(|item| &item.key == key)
    }

    fn begin(&self, key: &FileRequest) {
        let mut items = self.0.borrow_mut();
        if !items.iter().any(|item| &item.key == key) {
            items.push(PendingFile {
                key: key.clone(),
                waiting: false,
                demand: (key.3 == arkret_sdk::ContentBlockKind::File)
                    .then(|| Rc::new(FileDemand::default())),
            });
        }
    }

    fn demand(&self, key: &FileRequest) -> Option<Rc<FileDemand>> {
        self.0
            .borrow()
            .iter()
            .find(|item| &item.key == key && !item.waiting)?
            .demand
            .clone()
    }

    // A row rebuild must not retry a refused original on the user's behalf.
    fn waiting_for_retry(&self, key: &FileRequest) -> bool {
        self.0
            .borrow()
            .iter()
            .any(|item| &item.key == key && item.waiting)
    }

    fn set_waiting(&self, key: &FileRequest, waiting: bool) {
        if let Some(item) = self.0.borrow_mut().iter_mut().find(|item| &item.key == key) {
            item.waiting = waiting;
            if waiting && let Some(demand) = item.demand.take() {
                demand.cancel();
            } else if !waiting && item.key.3 == arkret_sdk::ContentBlockKind::File {
                item.demand.get_or_insert_with(Default::default);
            }
        }
    }

    fn take(&self, key: &FileRequest) -> bool {
        let mut pending = self.0.borrow_mut();
        if let Some(i) = pending.iter().position(|item| &item.key == key) {
            if let Some(demand) = pending.swap_remove(i).demand {
                demand.cancel();
            }
            true
        } else {
            false
        }
    }
}

fn attachment_name(content: &arkret_sdk::ContentBlock) -> &str {
    use arkret_sdk::ContentBlockKind;
    content
        .extra
        .get("filename")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| match content.kind {
            ContentBlockKind::Image | ContentBlockKind::Audio | ContentBlockKind::Video
                if !content.body.is_empty() =>
            {
                &content.body
            }
            _ => "attachment",
        })
}

pub(super) fn render_protocol_content(
    requests: &FileRequests,
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    source: &AuthenticatedMessageContent,
    actor: Option<&arkret_sdk::ActorId>,
    source_committed: bool,
    mentions: &[MentionNode],
    base_url: &str,
    image_visible: Bond<bool>,
) -> View {
    let content = &source.content;
    if content.kind == arkret_sdk::ContentBlockKind::Composite {
        return super::native::block(
            "content-blocks",
            content
                .parts
                .iter()
                .map(|part| {
                    render_protocol_content(
                        requests,
                        scope,
                        context.clone(),
                        &AuthenticatedMessageContent {
                            content: part.clone(),
                            ..source.clone()
                        },
                        actor,
                        source_committed,
                        mentions,
                        base_url,
                        image_visible,
                    )
                })
                .collect(),
        );
    }
    if content.kind == arkret_sdk::ContentBlockKind::Forwarded {
        use crate::i18n::{tr, tr_args};
        use crate::presentation::widgets::paragraph;
        // Only the enclosing Event authenticates a sender. A source hint must
        // never initiate a network lookup or provide a display identity.
        let header = actor.map_or_else(
            || tr("content.forwarded.snapshot"),
            |actor| tr_args("content.forwarded.by", &[("actor", actor.to_string())]),
        );
        let mut rows = vec![paragraph("forwarded-header", header)];
        if let Some(comment) = content
            .extra
            .get("comment")
            .and_then(|v| v["body"].as_str())
        {
            rows.push(paragraph("forwarded-comment", comment.to_owned()));
        }
        if let Some(entries) = content
            .extra
            .get("forwarded")
            .and_then(|v| v["forwarded_messages"].as_array())
        {
            for entry in entries {
                if let Some(label) = entry["claimed_sender_label"].as_str() {
                    rows.push(paragraph(
                        "forwarded-claim",
                        tr_args("content.forwarded.claim", &[("label", label.to_owned())]),
                    ));
                }
                if let Ok(snapshot) =
                    arkret_sdk::ContentBlock::from_value(entry["snapshot_content"].clone())
                {
                    rows.push(render_protocol_content(
                        requests,
                        scope,
                        context.clone(),
                        &AuthenticatedMessageContent {
                            content: snapshot,
                            ..source.clone()
                        },
                        actor,
                        source_committed,
                        &[],
                        base_url,
                        image_visible,
                    ));
                }
            }
        }
        return super::native::block("forwarded-snapshot", rows);
    }
    match content.rendered_encrypted_attachment() {
        Ok(Some(descriptor)) => {
            if !source_committed {
                return crate::presentation::widgets::paragraph(
                    "attachment-pending muted",
                    "Waiting for message acceptance…",
                );
            }
            let reader_source = source.clone();
            let reader = context.clone();
            let pending = matches!(
                content.kind,
                arkret_sdk::ContentBlockKind::File | arkret_sdk::ContentBlockKind::LongText
            )
            .then(|| {
                (
                    requests.clone(),
                    (
                        context.session_generation.get_untracked(),
                        source.source.clone(),
                        descriptor.blob_ref().clone(),
                        content.kind.clone(),
                    ),
                )
            });
            return attachment_on_demand(
                scope,
                context,
                content,
                image_visible,
                pending.clone(),
                move |scope, requested| {
                    verified_attachment(
                        scope,
                        reader.clone(),
                        reader_source.clone(),
                        descriptor.clone(),
                        requested,
                        pending.clone(),
                    )
                },
            );
        }
        Err(_) => {
            return Box::new(
                view()
                    .class("attachment-error")
                    .role(glory::render::Role::Alert)
                    .fill(text().content(crate::i18n::tr("content.attachment.failed"))),
            );
        }
        Ok(None) => {}
    }
    use crate::content::ContentBlock as DisplayBlock;
    if let Some(reference) = content.blob_ref() {
        let mime = content
            .extra
            .get("media_type")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream")
            .to_owned();
        let block = match content.kind {
            arkret_sdk::ContentBlockKind::Image => DisplayBlock::Image {
                blob_ref: reference.into(),
                alt: Some(content.body.clone()),
            },
            arkret_sdk::ContentBlockKind::Video => DisplayBlock::Video {
                blob_ref: reference.into(),
                media_type: mime,
            },
            arkret_sdk::ContentBlockKind::Audio => DisplayBlock::Audio {
                blob_ref: reference.into(),
                media_type: mime,
            },
            arkret_sdk::ContentBlockKind::LongText => DisplayBlock::LongText {
                blob_ref: reference.into(),
                fallback: content.body.clone(),
                markdown: content
                    .long_text_media_type()
                    .is_some_and(|media| media.text_format() == arkret_sdk::TextFormat::Markdown),
            },
            _ => DisplayBlock::Attachment {
                blob_ref: reference.into(),
                media_type: Some(mime),
            },
        };
        if matches!(
            content.kind,
            arkret_sdk::ContentBlockKind::Image
                | arkret_sdk::ContentBlockKind::Video
                | arkret_sdk::ContentBlockKind::Audio
                | arkret_sdk::ContentBlockKind::LongText
        ) {
            let renderer = context.clone();
            return attachment_on_demand(
                scope,
                context,
                content,
                image_visible,
                None,
                move |scope, _| {
                    crate::content::render_blocks(
                        scope,
                        renderer.clone(),
                        std::slice::from_ref(&block),
                    )
                },
            );
        }
        return crate::content::render_blocks(scope, context, &[block]);
    }
    render_message_body(
        scope,
        context,
        &content.body,
        content.text_format(),
        mentions,
        base_url,
    )
}

async fn load_verified_attachment(
    session: Rc<crate::presentation::InksonContext>,
    source: &AuthenticatedMessageContent,
    descriptor: &EncryptedAttachment,
    demand: Option<&Rc<FileDemand>>,
) -> anyhow::Result<std::rc::Rc<crate::attachments::artifact::Artifact>> {
    anyhow::ensure!(
        matches!(descriptor, EncryptedAttachment::WholeFile(_))
            || matches!(descriptor, EncryptedAttachment::Stream(s) if s.encryption_algorithm == arkret_models_crypto::StreamEncryptionAlgorithm::MlsExporterAeadXchacha20poly1305Stream),
        "unsupported_attachment_scheme"
    );
    if source.content.kind == arkret_sdk::ContentBlockKind::LongText {
        source.content.validate_long_text()?;
    }
    let generation = session.session_generation.get_untracked();
    let account = session
        .active_account
        .get_untracked()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("no attachment account"))?;
    let fence = crate::transport::auth::AuthoringSessionFence::capture()?;
    let cache_epoch = session.received_attachments.epoch();
    let file = demand.map(Rc::downgrade);
    let active = {
        let session = session.clone();
        let account = Some(account.clone());
        move || {
            file.as_ref()
                .is_none_or(|owner| owner.upgrade().is_some_and(|request| request.active()))
                && fence.check_session_identity().is_ok()
                && session.received_attachments.epoch() == cache_epoch
                && session.session_matches(generation, &account)
        }
    };
    let store = session.state_store.handle();
    let base = session.base_url.get_untracked();
    let credential = session.token.get_untracked();
    let http = crate::transport::auth::authed_api_ready(&base, credential)
        .await?
        .sdk_http_client()?;
    anyhow::ensure!(active(), "attachment session changed");
    let clients = crate::transport::EndpointClients::from_http(http.clone());
    let own = crate::transport::own_station_results::client_for_http(&http).await?;
    let original =
        garth::own_station_results::read_window_dependency_by_event_id(&own, &source.source)
            .await
            .map_err(ReadFailure::original)?
            .into_attachment_message(&own, &account.authority, &source.scope)?;
    let (context, root_context, key) = crate::attachments::read_attachment_key(
        &own,
        &store,
        &account.authority,
        &account.device_id,
        &original,
        &source.content,
        descriptor,
    )
    .await?;
    anyhow::ensure!(active(), "attachment session changed");
    let reference = descriptor.key_ref().group_state_ref.event_id()?;
    let resolver = |r: &EncryptedAttachmentGroupStateRef| {
        r.event_id().ok().filter(|id| id == &reference).map(|_| {
            arkret_crypto::blob_aead::ResolvedAttachmentGroupState {
                effective_scope: context.effective_scope.clone(),
                genesis_event_ref: context.genesis_event_ref.clone(),
                epoch: context.epoch,
            }
        })
    };
    let inline = match source.content.kind {
        arkret_sdk::ContentBlockKind::Image => matches!(
            descriptor.media_type(),
            "image/png"
                | "image/jpeg"
                | "image/gif"
                | "image/webp"
                | "image/avif"
                | "image/bmp"
                | "image/x-icon"
        ),
        arkret_sdk::ContentBlockKind::Audio => descriptor.media_type().starts_with("audio/"),
        arkret_sdk::ContentBlockKind::Video => descriptor.media_type().starts_with("video/"),
        _ => false,
    };
    let mut builder = crate::attachments::artifact::Builder::new(descriptor.media_type(), inline)?;
    if let EncryptedAttachment::Stream(stream) = descriptor {
        let segments =
            crate::attachments::received::Segments::new(stream.size_bytes, stream.segment_bytes)?;
        let cache_key = arkret_sdk::canonical::canonical_sha256(&(
            generation,
            &base,
            &account.authority,
            &account.device_id,
            &source.scope,
            &source.source,
            &source.content,
            descriptor,
            &context,
        ))?;
        let mut verifier =
            arkret_crypto::blob_aead::StreamDecryptor::new(descriptor, &key, &resolver)?;
        let reference = stream.blob_ref.clone();
        let current = active.clone();
        let transport_session = own.clone();
        let block = source.content.clone();
        let staged = session
            .received_attachments
            .get_for(demand, cache_key.clone(), async move {
                let mut staged =
                    crate::attachments::artifact::Builder::new("application/octet-stream", false)?;
                let mut text =
                    (block.kind == arkret_sdk::ContentBlockKind::LongText).then(TextIntegrity::new);
                for batch in segments.batches() {
                    anyhow::ensure!(current(), "attachment session changed");
                    let blob = clients.blob();
                    let mut request = std::pin::pin!(blob.download_attachment_range(
                        &reference,
                        segments.offset(batch.start),
                        segments.length(&batch),
                        segments.total(),
                    ));
                    // Recheck the original client before every poll, including
                    // a suspended range resumed by a freshly verified row.
                    let bytes = std::future::poll_fn(|cx| {
                        if !current() || transport_session.check_session().is_err() {
                            return std::task::Poll::Ready(Err(ReadFailure::Failed));
                        }
                        request.as_mut().poll(cx).map_err(ReadFailure::blob)
                    })
                    .await?;
                    transport_session.check_session()?;
                    anyhow::ensure!(current(), "attachment session changed");
                    for (index, part) in segments.parts(batch, &bytes) {
                        let plaintext =
                            zeroize::Zeroizing::new(verifier.push_segment(index, part)?);
                        if let Some(text) = &mut text {
                            text.push(&plaintext)?;
                        }
                    }
                    staged.push(&bytes)?;
                }
                verifier.finish()?;
                if let Some(text) = text {
                    text.finish(&block)?;
                }
                Ok(staged)
            })
            .await?;
        anyhow::ensure!(active(), "attachment session changed");
        let mut verified =
            arkret_crypto::blob_aead::StreamDecryptor::new(descriptor, &key, &resolver)?;
        let replay = async {
            for batch in segments.batches() {
                anyhow::ensure!(active(), "attachment session changed");
                let bytes = segments.read(&staged, &batch).await?;
                for (index, part) in segments.parts(batch, &bytes) {
                    let plaintext = zeroize::Zeroizing::new(verified.push_segment(index, part)?);
                    builder.push(&plaintext)?;
                }
            }
            verified.finish()?;
            anyhow::ensure!(
                builder.size() == stream.size_bytes,
                "attachment result changed"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = replay {
            session.received_attachments.discard(&cache_key, &staged);
            return Err(error);
        }
    } else {
        // Whole-file AEAD authenticates the complete object before any release.
        let total = descriptor
            .size_bytes()
            .checked_add(16)
            .filter(|n| *n <= 64 * 1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("whole-file attachment exceeds local limit"))?;
        let bytes = clients
            .blob()
            .download_attachment_range(descriptor.blob_ref(), 0, usize::try_from(total)?, total)
            .await
            .map_err(ReadFailure::blob)?;
        anyhow::ensure!(active(), "attachment session changed");
        let (plaintext, _) = arkret_crypto::blob_aead::open_whole_file_attachment(
            &bytes,
            descriptor,
            &key,
            &root_context,
        )?;
        builder.push(&zeroize::Zeroizing::new(plaintext))?;
    }
    // Re-read authority at release: a transfer or local replay may span revocation.
    let current_original =
        garth::own_station_results::read_window_dependency_by_event_id(&own, &source.source)
            .await
            .map_err(ReadFailure::original)?
            .into_attachment_message(&own, &account.authority, &source.scope)?;
    let (current_context, current_root, current_key) = crate::attachments::read_attachment_key(
        &own,
        &store,
        &account.authority,
        &account.device_id,
        &current_original,
        &source.content,
        descriptor,
    )
    .await?;
    anyhow::ensure!(
        active()
            && current_context == context
            && root_context == current_root
            && *current_key == *key,
        "attachment authorization changed"
    );
    let actor = arkret_sdk::ActorId::account(account.authority.clone());
    let endpoint = arkret_sdk::EndpointId::Device {
        device_id: account.device_id.clone(),
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    garth::mls::content_roots::ContentRootVault::new(secure.as_ref(), &actor, &endpoint)
        .bind_authenticated_attachment(&context, descriptor.blob_ref())
        .await?;
    let artifact = builder.finish().await?;
    current_original.full(&own, &account.authority)?;
    anyhow::ensure!(active(), "attachment session changed");
    Ok(artifact)
}

struct TextIntegrity {
    carry: Vec<u8>,
    prefix: Vec<u8>,
    lines: u64,
}
impl TextIntegrity {
    fn new() -> Self {
        Self {
            carry: Vec::new(),
            prefix: Vec::new(),
            lines: 1,
        }
    }
    fn push(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        anyhow::ensure!(!bytes.contains(&b'\r'), "long text is not normalized");
        self.lines += bytes.iter().filter(|b| **b == b'\n').count() as u64;
        let take = bytes
            .len()
            .min(4099_usize.saturating_sub(self.prefix.len()));
        self.prefix.extend_from_slice(&bytes[..take]);
        let mut complete = zeroize::Zeroizing::new(std::mem::take(&mut self.carry));
        complete.extend_from_slice(bytes);
        if let Err(error) = std::str::from_utf8(&complete) {
            anyhow::ensure!(error.error_len().is_none(), "long text is not UTF-8");
            self.carry
                .extend_from_slice(&complete[error.valid_up_to()..]);
            anyhow::ensure!(
                self.carry.len() <= 3,
                "long text UTF-8 boundary exceeds its bound"
            );
        }
        Ok(())
    }
    fn finish(self, content: &arkret_sdk::ContentBlock) -> anyhow::Result<()> {
        anyhow::ensure!(self.carry.is_empty(), "long text UTF-8 is truncated");
        anyhow::ensure!(
            content.extra.get("line_count").and_then(Value::as_u64) == Some(self.lines),
            "long-text line count differs"
        );
        if content.extra.get("body_kind").and_then(Value::as_str) == Some("prefix") {
            let mut end = self.prefix.len().min(4096);
            while std::str::from_utf8(&self.prefix[..end]).is_err() && end > 0 {
                end -= 1;
            }
            anyhow::ensure!(
                content.body.as_bytes() == &self.prefix[..end],
                "long-text prefix differs"
            );
        }
        Ok(())
    }
}

fn observe_history_key_revision(
    scope: &Scope,
    live_epoch: Cage<u64>,
    read: impl Fn() -> u64 + 'static,
) -> Cage<u64> {
    let revision = scope.cage(read());
    scope.effect(move || {
        let _ = live_epoch.get();
        let next = read();
        if revision.get_untracked() != next {
            revision.revise(|value| *value = next);
        }
    });
    revision
}

pub(super) fn attachment_on_demand(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    content: &arkret_sdk::ContentBlock,
    image_visible: Bond<bool>,
    pending: Option<(FileRequests, FileRequest)>,
    render: impl Fn(&Scope, Cage<bool>) -> View + 'static,
) -> View {
    use arkret_sdk::ContentBlockKind;

    use crate::presentation::widgets::{paragraph, reactive_distinct};
    let kind = content.kind.clone();
    let is_image = kind == ContentBlockKind::Image;
    let requested = scope.cage(
        pending
            .as_ref()
            .is_some_and(|(requests, key)| requests.requested(key)),
    );
    let name = attachment_name(content).to_owned();
    let prefix = (kind == ContentBlockKind::LongText).then(|| content.body.clone());
    let demand = scope.bond(move || requested.get() || (is_image && image_visible.get()));
    reactive_distinct(demand, move |scope, loading| {
        if loading {
            return render(scope, requested);
        }
        let mut children = Vec::new();
        if let Some(prefix) = &prefix {
            children.push(paragraph("attachment-text-prefix", prefix.clone()));
        }
        let label: Vary<String> = match kind {
            ContentBlockKind::LongText => context
                .translated(scope, "content.attachment.full_text")
                .into(),
            ContentBlockKind::Audio | ContentBlockKind::Video | ContentBlockKind::Image => {
                let key = match kind {
                    ContentBlockKind::Audio => "content.attachment.load_audio",
                    ContentBlockKind::Video => "content.attachment.load_video",
                    _ => "content.attachment.load_image",
                };
                let name = name.clone();
                context
                    .translated_args(scope, key, move || vec![("name", name.clone())])
                    .into()
            }
            _ => name.clone().into(),
        };
        let pending = pending.clone();
        children.push(super::native::button(
            label,
            "secondary attachment-open",
            true,
            move || {
                if let Some((requests, key)) = &pending {
                    requests.begin(key);
                }
                requested.revise(|value| *value = true);
            },
        ));
        super::native::block("attachment-preview", children)
    })
}

fn verified_attachment(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    source: AuthenticatedMessageContent,
    descriptor: EncryptedAttachment,
    requested: Cage<bool>,
    pending: Option<(FileRequests, FileRequest)>,
) -> View {
    use crate::presentation::widgets::{paragraph, reactive_distinct, resource};
    let request_context = context.clone();
    let request_source = source.clone();
    let request_descriptor = descriptor.clone();
    let key_context = context.clone();
    let key_revision = observe_history_key_revision(scope, context.realm_live_epoch, move || {
        key_context
            .state_store
            .read(|store| store.historical_content_rosters.content_key_revision())
    });
    let current_request = pending.clone();
    let loaded = resource(scope, move || {
        let current_request = current_request.clone();
        let _ = key_revision.get();
        let generation = request_context.session_generation.get();
        let account = request_context.active_account.get();
        let _ = request_context.token.get();
        let _ = request_context.base_url.get();
        let context = request_context.clone();
        let source = request_source.clone();
        let descriptor = request_descriptor.clone();
        async move {
            if !context.session_matches(generation, &account) {
                return Ok(Err(ReadFailure::Failed));
            }
            if current_request
                .as_ref()
                .is_some_and(|(requests, key)| requests.waiting_for_retry(key))
            {
                return Ok(Err(ReadFailure::OriginalUnavailable));
            }
            let demand = current_request
                .as_ref()
                .and_then(|(requests, key)| requests.demand(key));
            let artifact =
                load_verified_attachment(context.clone(), &source, &descriptor, demand.as_ref())
                    .await
                    .map_err(ReadFailure::classify);
            if demand.as_ref().is_some_and(|request| !request.active()) {
                return Ok(Err(ReadFailure::Failed));
            }
            if artifact.is_err()
                && let Some(demand) = demand
            {
                demand.release();
            }
            if !context.session_matches(generation, &account) {
                return Ok(Err(ReadFailure::Failed));
            }
            Ok(artifact)
        }
    });
    let name = attachment_name(&source.content).to_owned();
    let retry = loaded.clone();
    let file_requested = std::cell::Cell::new(
        requested.get_untracked()
            && !matches!(
                source.content.kind,
                arkret_sdk::ContentBlockKind::Image
                    | arkret_sdk::ContentBlockKind::Video
                    | arkret_sdk::ContentBlockKind::Audio
                    | arkret_sdk::ContentBlockKind::LongText
            ),
    );
    let content = reactive_distinct(loaded.data, move |scope, result| {
        let Some(result) = result else {
            let mut views = vec![paragraph("attachment-loading", "Verifying attachment…")];
            if requested.get_untracked() {
                let pending = pending.clone();
                views.push(super::native::button(
                    context.translated(scope, "common.cancel"),
                    "secondary attachment-cancel",
                    true,
                    move || {
                        if let Some((requests, key)) = &pending {
                            requests.take(key);
                        }
                        requested.revise(|value| *value = false);
                    },
                ));
            }
            return super::native::block("attachment-progress", views);
        };
        // The widget reserves its outer String error for resource failures.
        // Keep the typed read outcome intact until this rendering boundary.
        let artifact = match result.unwrap_or(Err(ReadFailure::Failed)) {
            Ok(artifact) => artifact,
            Err(error) => {
                let retry = retry.clone();
                let pending = pending.clone();
                if error == ReadFailure::OriginalUnavailable
                    && let Some((requests, key)) = &pending
                {
                    requests.set_waiting(key, true);
                }
                let (class, key, can_retry) = match error {
                    ReadFailure::WaitingMaterial => (
                        "badge attachment-waiting-material",
                        "content.attachment.waiting_material",
                        true,
                    ),
                    ReadFailure::NoAttachmentKey => (
                        "muted attachment-missing-key",
                        "content.attachment.no_key",
                        true,
                    ),
                    ReadFailure::OriginalUnavailable => (
                        "attachment-error attachment-original-unavailable",
                        "content.attachment.no_original",
                        true,
                    ),
                    ReadFailure::BlobUnavailable => {
                        ("attachment-error", "content.attachment.no_blob", true)
                    }
                    ReadFailure::AccessDenied => (
                        "attachment-error attachment-revoked",
                        "content.attachment.access_denied",
                        false,
                    ),
                    ReadFailure::Failed => (
                        "attachment-error attachment-verification-failed",
                        "content.attachment.failed",
                        true,
                    ),
                };
                let message = crate::i18n::tr(key);
                let mut children: Vec<View> = vec![Box::new(
                    view()
                        .class(class)
                        .role(glory::render::Role::Alert)
                        .fill(text().content(message)),
                )];
                if can_retry {
                    children.push(super::native::button(
                        context.translated(scope, "common.retry"),
                        "secondary attachment-retry",
                        true,
                        move || {
                            if let Some((requests, key)) = &pending {
                                requests.set_waiting(key, false);
                            }
                            retry.reload();
                        },
                    ));
                }
                return super::native::block("attachment-failure", children);
            }
        };
        let _ = scope.retain(artifact.clone());
        if source.content.kind == arkret_sdk::ContentBlockKind::LongText {
            return verified_long_text(
                scope,
                context.clone(),
                artifact,
                name.clone(),
                descriptor.media_type() == "text/markdown",
            );
        }
        match source.content.kind {
            arkret_sdk::ContentBlockKind::Image if artifact.inline => {
                verified_image(scope, context.clone(), artifact, name.clone())
            }
            arkret_sdk::ContentBlockKind::Video if artifact.inline => verified_media(
                scope,
                context.clone(),
                artifact,
                name.clone(),
                descriptor.media_type(),
                true,
            ),
            arkret_sdk::ContentBlockKind::Audio if artifact.inline => verified_media(
                scope,
                context.clone(),
                artifact,
                name.clone(),
                descriptor.media_type(),
                false,
            ),
            _ => artifact_save_control(
                scope,
                context.clone(),
                artifact,
                name.clone(),
                false,
                name.clone(),
                file_requested.replace(false)
                    && pending
                        .as_ref()
                        .is_none_or(|(requests, key)| requests.take(key)),
            ),
        }
    });
    super::native::block("verified-attachment", vec![content])
}

#[cfg(target_arch = "wasm32")]
fn verified_image(
    _scope: &Scope,
    _context: Rc<crate::presentation::InksonContext>,
    artifact: Rc<crate::attachments::artifact::Artifact>,
    name: String,
) -> View {
    Box::new(
        image()
            .class("verified-attachment-image")
            .source(artifact.url.clone())
            .alt(name),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn verified_image(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    artifact: Rc<crate::attachments::artifact::Artifact>,
    name: String,
) -> View {
    use crate::presentation::widgets::{paragraph, reactive_distinct, resource};
    let owner = scope.downgrade();
    let request_context = context.clone();
    let request_artifact = artifact.clone();
    let generation = context.session_generation.get_untracked();
    let account = context.active_account.get_untracked();
    let registered = resource(scope, move || {
        let account = account.clone();
        let context = request_context.clone();
        let artifact = request_artifact.clone();
        let owner = owner.clone();
        async move {
            if !context.session_matches(generation, &account) || owner.upgrade().is_none() {
                return Err("attachment session changed".into());
            }
            let (mime, bytes) = artifact
                .native_image_bytes()
                .await
                .map_err(|error| format!("{error:#}"))?;
            let scope = owner.upgrade().ok_or("The image owner was retired.")?;
            if !context.session_matches(generation, &account) {
                return Err("attachment session changed".into());
            }
            context.register_native_image(&scope, &mime, bytes)
        }
    });
    reactive_distinct(registered.data, move |scope, result| match result {
        None => paragraph("attachment-loading", "Loading verified image…"),
        Some(Ok(url)) => Box::new(
            image()
                .class("verified-attachment-image")
                .source(url)
                .alt(name.clone()),
        ),
        Some(Err(error)) => super::native::block(
            "verified-attachment-image-error",
            vec![
                Box::new(
                    view()
                        .class("attachment-error")
                        .role(glory::render::Role::Alert)
                        .fill(text().content(error)),
                ),
                artifact_download(scope, context.clone(), artifact.clone(), name.clone()),
            ],
        ),
    })
}

fn verified_media(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    artifact: Rc<crate::attachments::artifact::Artifact>,
    name: String,
    mime: &str,
    video: bool,
) -> View {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (context, name, mime);
        crate::content::media_url(scope, artifact.url.clone(), video)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let extension = match mime {
            "video/mp4" => Some("mp4"),
            "video/quicktime" => Some("mov"),
            "audio/mpeg" => Some("mp3"),
            "audio/mp4" => Some("m4a"),
            "audio/ogg" => Some("ogg"),
            "audio/wav" | "audio/x-wav" => Some("wav"),
            "audio/flac" | "audio/x-flac" => Some("flac"),
            "audio/aac" => Some("aac"),
            "audio/webm" | "video/webm" => Some("webm"),
            _ => None,
        };
        let has_extension = std::path::Path::new(&name).extension().is_some();
        let filename = match (has_extension, extension) {
            (false, Some(extension)) => format!("{name}.{extension}"),
            _ => name,
        };
        artifact_save_control(
            scope,
            context,
            artifact,
            filename,
            true,
            if video {
                "Save and open video".into()
            } else {
                "Save and open audio".into()
            },
            false,
        )
    }
}

type TextPageSelection = (String, u64);
type LoadedTextPage = Option<(TextPageSelection, std::result::Result<String, String>)>;
fn verified_text_page(
    scope: &Scope,
    artifact: impl Into<Vary<Rc<crate::attachments::artifact::Artifact>>>,
) -> (Cage<TextPageSelection>, Cage<LoadedTextPage>) {
    let artifact = artifact.into();
    let selection = scope.cage((glory::core::untracked(|| artifact.get()).url.clone(), 0_u64));
    let loaded = scope.cage(None);
    let revision = Rc::new(std::cell::Cell::new(0_u64));
    let requested = Rc::new(std::cell::RefCell::new(None::<TextPageSelection>));
    let running = Rc::new(std::cell::RefCell::new(None::<glory::core::TaskToken>));
    let owner = scope.downgrade();
    scope.effect(move || {
        let artifact = artifact.get();
        let mut binding = selection.get();
        if binding.0 != artifact.url {
            binding = (artifact.url.clone(), 0);
            selection.revise(|value| *value = binding.clone());
        }
        if requested.borrow().as_ref() == Some(&binding) {
            return;
        }
        *requested.borrow_mut() = Some(binding.clone());
        if let Some(task) = running.borrow_mut().take() {
            task.cancel();
        }
        loaded.revise(|value| *value = None);
        let next = revision.get().wrapping_add(1);
        revision.set(next);
        let Some(scope) = owner.upgrade() else { return };
        let owner = owner.clone();
        let revision = revision.clone();
        if let Ok(task) = scope.spawn(async move {
            let text = artifact
                .text_page(binding.1, 65536)
                .await
                .map_err(|error| format!("{error:#}"));
            if owner.upgrade().is_some()
                && revision.get() == next
                && selection.get_untracked() == binding
            {
                loaded.revise(|value| *value = Some((binding, text)));
            }
        }) {
            *running.borrow_mut() = Some(task);
        }
    });
    (selection, loaded)
}

fn verified_long_text(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    artifact: Rc<crate::attachments::artifact::Artifact>,
    name: String,
    markdown: bool,
) -> View {
    use super::native::{block, button};
    use crate::presentation::widgets::{line, paragraph, reactive_distinct};
    let (selection, loaded) = verified_text_page(scope, artifact.clone());
    let last = artifact.size.saturating_sub(1) / 65536;
    let page = scope.bond(move || {
        let selected = selection.get();
        loaded
            .get()
            .and_then(|(binding, result)| (binding == selected).then_some(result))
    });
    let render_context = context.clone();
    let body = reactive_distinct(page, move |scope, result| match result {
        Some(Ok(body)) if markdown => crate::content::render_blocks(
            scope,
            render_context.clone(),
            &[crate::content::ContentBlock::Markdown(
                crate::content::renderer::markdown_to_safe_html(&body),
            )],
        ),
        Some(Ok(body)) => Box::new(
            text()
                .kind(glory::render::TextKind::Code)
                .class("verified-long-text-page")
                .content(body),
        ),
        Some(Err(error)) => Box::new(
            view()
                .role(glory::render::Role::Alert)
                .fill(text().content(error)),
        ),
        None => paragraph("muted", "Loading text…"),
    });
    let previous_identity = artifact.url.clone();
    let next_identity = artifact.url.clone();
    let last_identity = artifact.url.clone();
    block(
        "verified-long-text",
        vec![
            Box::new(
                view()
                    .class("verified-long-text-viewport")
                    .role(glory::render::Role::Section)
                    .name("Message text")
                    .fill(body),
            ),
            line(
                "actions",
                vec![
                    button(
                        "Previous page",
                        "secondary verified-long-text-previous",
                        scope.bond(move || selection.get().1 > 0),
                        move || {
                            selection.revise(|value| {
                                *value = (previous_identity.clone(), value.1.saturating_sub(1))
                            })
                        },
                    ),
                    button(
                        "Next page",
                        "secondary verified-long-text-next",
                        scope.bond(move || selection.get().1 < last),
                        move || {
                            selection.revise(|value| {
                                *value = (next_identity.clone(), (value.1 + 1).min(last))
                            })
                        },
                    ),
                    button(
                        "Last page",
                        "secondary verified-long-text-last",
                        scope.bond(move || selection.get().1 < last),
                        move || selection.revise(|value| *value = (last_identity.clone(), last)),
                    ),
                    artifact_download(scope, context, artifact, name),
                ],
            ),
        ],
    )
}

fn artifact_download(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    artifact: Rc<crate::attachments::artifact::Artifact>,
    name: String,
) -> View {
    artifact_save_control(scope, context, artifact, name.clone(), false, name, false)
}

#[derive(Clone)]
struct ArtifactSaveFence {
    owner: glory::ui::WeakScope,
    context: Rc<crate::presentation::InksonContext>,
    generation: u64,
    account: Option<crate::config::ActiveAccountContext>,
}

impl ArtifactSaveFence {
    fn current(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.owner.upgrade().is_some(),
            "The attachment owner was retired."
        );
        anyhow::ensure!(
            self.context.session_matches(self.generation, &self.account),
            "The attachment session changed."
        );
        Ok(())
    }
}

fn artifact_save_control(
    scope: &Scope,
    context: Rc<crate::presentation::InksonContext>,
    artifact: Rc<crate::attachments::artifact::Artifact>,
    name: String,
    open_media: bool,
    label: String,
    start_now: bool,
) -> View {
    let busy = scope.cage(false);
    let status = scope.cage(String::new());
    let filename = name;
    let fence = ArtifactSaveFence {
        owner: scope.downgrade(),
        generation: context.session_generation.get_untracked(),
        account: context.active_account.get_untracked(),
        context,
    };
    #[cfg(not(target_arch = "wasm32"))]
    let active = Rc::new(std::cell::RefCell::new(None::<glory::core::TaskToken>));
    let save = move || {
        if busy.get_untracked() {
            return;
        }
        if let Err(error) = fence.current() {
            status.revise(|value| *value = error.to_string());
            return;
        }
        // The browser already owns the verified object URL. Dispatch while the
        // requesting row is live, before a render can cancel a deferred task.
        #[cfg(target_arch = "wasm32")]
        {
            let _ = open_media;
            let result =
                crate::components::platform_io::download_artifact(&artifact.url, &filename);
            status.revise(|value| *value = result.err().map(|e| e.to_string()).unwrap_or_default());
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let Some(scope) = fence.owner.upgrade() else {
                return;
            };
            busy.revise(|value| *value = true);
            status.revise(String::clear);
            let artifact = artifact.clone();
            let name = filename.clone();
            let current = fence.clone();
            let task = scope.spawn(async move {
                let result = save_artifact(artifact, name, &current, open_media).await;
                if current.current().is_ok() {
                    let _ = status.try_revise(|value| {
                        *value = result
                            .err()
                            .map(|error| error.to_string())
                            .unwrap_or_default()
                    });
                    let _ = busy.try_revise(|value| *value = false);
                }
            });
            match task {
                Ok(task) => {
                    if let Some(previous) = active.borrow_mut().replace(task) {
                        previous.cancel();
                    }
                }
                Err(error) => {
                    busy.revise(|value| *value = false);
                    status.revise(|value| *value = error.to_string());
                }
            }
        }
    };
    if start_now {
        save();
    }
    let action = super::native::button(
        label,
        if open_media {
            "secondary verified-attachment-media-open"
        } else {
            "secondary verified-attachment-download"
        },
        scope.bond(move || !busy.get()),
        save,
    );
    super::native::block(
        "verified-attachment-download-row",
        vec![
            action,
            crate::presentation::widgets::paragraph("muted", status),
        ],
    )
}

#[cfg(not(target_arch = "wasm32"))]
async fn save_artifact(
    artifact: Rc<crate::attachments::artifact::Artifact>,
    name: String,
    fence: &ArtifactSaveFence,
    open_media: bool,
) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    fence.current()?;
    let Some(path) = crate::components::platform_io::choose_destination(name).await? else {
        return Ok(());
    };
    fence.current()?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("download destination unavailable"))?;
    let temporary = tempfile::NamedTempFile::new_in(parent)?;
    let (file, temporary) = temporary.into_parts();
    let mut output = tokio::fs::File::from_std(file);
    let mut response = reqwest::Client::new()
        .get(&artifact.url)
        .send()
        .await?
        .error_for_status()?;
    fence.current()?;
    let mut size = 0_u64;
    while let Some(chunk) = response.chunk().await? {
        fence.current()?;
        size = size
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("download size overflow"))?;
        anyhow::ensure!(
            size <= artifact.size,
            "verified download exceeded its commitment"
        );
        output.write_all(&chunk).await?;
        fence.current()?;
    }
    anyhow::ensure!(size == artifact.size, "verified download was truncated");
    output.flush().await?;
    fence.current()?;
    output.sync_all().await?;
    fence.current()?;
    drop(output);
    temporary.persist(&path).map_err(|error| error.error)?;
    if open_media {
        fence.current()?;
        crate::content::open_saved_media(&path).map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod reader_tests;

#[cfg(test)]
mod demand_tests {
    use arkret_sdk::{ContentBlock, ContentBlockKind, DigestSuite};

    use super::*;
    #[test]
    fn media_names_use_the_authenticated_body_but_text_is_never_a_filename() {
        for kind in [
            ContentBlockKind::Image,
            ContentBlockKind::Audio,
            ContentBlockKind::Video,
        ] {
            assert_eq!(
                attachment_name(&ContentBlock::new(kind, "media.png")),
                "media.png"
            );
        }
        assert_eq!(
            attachment_name(&ContentBlock::new(
                ContentBlockKind::LongText,
                "private prefix"
            )),
            "attachment"
        );
        assert_eq!(
            attachment_name(
                &ContentBlock::new(ContentBlockKind::File, "body")
                    .with_field("filename", serde_json::json!("document.bin"))
            ),
            "document.bin"
        );
    }

    #[test]
    fn file_demand_survives_body_rebuild_once_and_cannot_cross_sessions_or_events() {
        let requests = FileRequests::default();
        let key = (
            1,
            arkret_sdk::EventId::from_digest(DigestSuite::Sha256, [1; 32]),
            arkret_sdk::BlobRef::from_sha256([0x44; 32]),
            arkret_sdk::ContentBlockKind::File,
        );
        requests.begin(&key);
        requests.begin(&key);
        let first = requests.demand(&key).unwrap();
        requests.set_waiting(&key, true);
        assert!(!first.active());
        let rebuilt = requests.clone();
        assert!(rebuilt.waiting_for_retry(&key));
        assert!(!rebuilt.waiting_for_retry(&(2, key.1.clone(), key.2.clone(), key.3.clone())));
        rebuilt.set_waiting(&key, false);
        let next = rebuilt.demand(&key).unwrap();
        assert!(next.active());
        assert!(!Rc::ptr_eq(&first, &next));
        assert!(!requests.waiting_for_retry(&key));
        assert!(!rebuilt.take(&(2, key.1.clone(), key.2.clone(), key.3.clone())));
        assert!(!rebuilt.take(&(
            1,
            arkret_sdk::EventId::from_digest(DigestSuite::Sha256, [2; 32]),
            key.2.clone(),
            key.3.clone()
        )));
        assert!(rebuilt.take(&key));
        assert!(!next.active());
        assert!(!requests.take(&key));

        let mut text = key.clone();
        text.3 = arkret_sdk::ContentBlockKind::LongText;
        requests.begin(&text);
        assert!(rebuilt.requested(&text));
        assert!(!rebuilt.take(&key));
        assert!(requests.requested(&text));
        assert!(rebuilt.take(&text));
        assert!(!requests.requested(&text));
    }
}
