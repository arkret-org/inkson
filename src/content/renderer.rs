//! Message content parser and semantic renderer.
//!
//! See the module-level doc on [`crate::content`] for the design intent
//! and the boundaries set by task A3.

use std::rc::Rc;

use glory::prelude::*;
use pulldown_cmark::{CowStr, Event, Options, Parser as MdParser, Tag, TagEnd, html as md_html};

pub use super::blob_widgets::authenticated_blob_image;
use crate::presentation::{InksonContext, View, widgets};

const LONG_TEXT_MARKER_PREFIX: &str = "\u{1e}ak.long_text.v1:";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct LongTextMarker {
    blob_ref: String,
    fallback: String,
    format: String,
}

/// Encode a plaintext long-text descriptor for the local chat projection.
///
/// This marker is never protocol wire data. It lets the synchronous projection
/// preserve the Blob ref until the renderer can perform an authenticated
/// asynchronous fetch.
pub(crate) fn encode_long_text_marker(
    blob_ref: &str,
    fallback: &str,
    format: &str,
) -> Option<String> {
    serde_json::to_string(&LongTextMarker {
        blob_ref: blob_ref.to_owned(),
        fallback: fallback.to_owned(),
        format: format.to_owned(),
    })
    .ok()
    .map(|json| format!("{LONG_TEXT_MARKER_PREFIX}{json}"))
}

fn decode_long_text_marker(body: &str) -> Option<LongTextMarker> {
    serde_json::from_str(body.strip_prefix(LONG_TEXT_MARKER_PREFIX)?).ok()
}

/// Marker recognised in message bodies that points at an uploaded blob.
///
/// Produced by chat composer drag-and-drop when the upload pipeline sends
/// bytes via
/// `BlobEndpoints::upload_bytes` (A6.2).
const ATTACHMENT_MARKER_PREFIX: &str = "[Attachment:";
const ATTACHMENT_MARKER_SUFFIX: char = ']';

/// Structured content unit emitted by [`parse_message_body_with_format`].
///
/// Every variant carries enough information for [`render_blocks`] to
/// produce a self-contained Glory subtree without re-parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentBlock {
    /// Raw plaintext — used when the body contains no markdown
    /// constructs and no detectable URLs. Rendered as a `<p>` so the
    /// surrounding flow keeps a baseline.
    Text(String),
    /// HTML rendered by pulldown-cmark from a markdown source. Raw
    /// HTML pass-through is disabled at the parser level (see
    /// [`markdown_to_safe_html`]).
    Markdown(String),
    /// Image attachment (heuristic — extension hint or explicit media
    /// type).
    Image {
        blob_ref: String,
        alt: Option<String>,
    },
    /// Video attachment.
    Video {
        blob_ref: String,
        media_type: String,
    },
    /// Audio attachment.
    Audio {
        blob_ref: String,
        media_type: String,
    },
    /// Fenced markdown code block surfaced separately so it can carry
    /// language metadata and (eventually) a copy-to-clipboard button.
    /// Currently only emitted by tests that fabricate the variant —
    /// the parser folds fenced code into the surrounding `Markdown`
    /// block because pulldown-cmark already renders `<pre><code>`.
    CodeBlock { lang: Option<String>, code: String },
    /// Placeholder for an external link preview. The real OG-fetch
    /// pipeline is a follow-up; for now we render the URL itself with a
    /// clickable seal so it's at least navigable.
    LinkPreview {
        url: String,
        title: Option<String>,
        description: Option<String>,
    },
    /// Attachment marker whose mime type we can't classify — rendered
    /// as a download link via [`ContentBlock::Attachment`].
    Attachment {
        blob_ref: String,
        media_type: Option<String>,
    },
    /// Blob-backed long text. The fallback is visible until the authenticated,
    /// content-address-verified full body has loaded.
    LongText {
        blob_ref: String,
        fallback: String,
        markdown: bool,
    },
    /// Fallback for malformed / unrecognised content. Rendered inside
    /// a `<pre>` to make the raw payload obvious for debugging.
    Unknown(String),
}

/// Parse protocol message content according to its declared discriminator.
///
/// Missing formats and unsupported ProseMirror JSON deliberately render the
/// `body` fallback as literal text. Only `format=markdown` enters the Markdown
/// parser and its sanitization boundary.
pub fn parse_message_body_with_format(
    body: &str,
    format: Option<arkret_sdk::TextFormat>,
) -> Vec<ContentBlock> {
    if let Some(marker) = decode_long_text_marker(body) {
        return vec![ContentBlock::LongText {
            blob_ref: marker.blob_ref,
            fallback: marker.fallback,
            markdown: marker.format == "markdown",
        }];
    }
    if body.trim().is_empty() {
        return Vec::new();
    }
    match format {
        Some(arkret_sdk::TextFormat::Markdown) => parse_rich_message_body(body, true),
        Some(arkret_sdk::TextFormat::Plain | arkret_sdk::TextFormat::ProsemirrorJson) | None => {
            vec![ContentBlock::Text(body.to_owned())]
        }
    }
}

/// Parse local, non-protocol editor previews that do not carry a Content Block
/// format. This heuristic boundary must not be used for received chat Events.
pub fn parse_local_preview_body(body: &str) -> Vec<ContentBlock> {
    if let Some(marker) = decode_long_text_marker(body) {
        return vec![ContentBlock::LongText {
            blob_ref: marker.blob_ref,
            fallback: marker.fallback,
            markdown: marker.format == "markdown",
        }];
    }
    parse_rich_message_body(body, false)
}

/// Parse a local editor preview whose source has no protocol discriminator.
/// Received chat Events must use [`parse_message_body_with_format`].
pub fn parse_message_body(body: &str) -> Vec<ContentBlock> {
    parse_local_preview_body(body)
}

fn parse_rich_message_body(body: &str, declared_markdown: bool) -> Vec<ContentBlock> {
    if body.trim().is_empty() {
        return Vec::new();
    }

    let mut blocks: Vec<ContentBlock> = Vec::new();
    // Buffer of consecutive non-attachment lines that will be folded
    // into a single Markdown/Text block.
    let mut text_buf: Vec<String> = Vec::new();

    let flush_text = |buf: &mut Vec<String>, out: &mut Vec<ContentBlock>| {
        if buf.is_empty() {
            return;
        }
        let chunk = buf.join("\n");
        buf.clear();
        push_text_chunk(&chunk, out, declared_markdown);
    };

    let mut code = MdParser::new_ext(body, markdown_options())
        .into_offset_iter()
        .filter_map(|(event, range)| {
            matches!(
                event,
                Event::Start(Tag::CodeBlock(_) | Tag::HtmlBlock)
                    | Event::Code(_)
                    | Event::Html(_)
                    | Event::InlineHtml(_)
            )
            .then_some(range)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .peekable();
    let mut offset = 0;
    for line in body.split('\n') {
        while code.peek().is_some_and(|range| range.end <= offset) {
            code.next();
        }
        let literal = code
            .peek()
            .is_some_and(|range| range.start < offset + line.len() + 1 && range.end > offset);
        if let Some(block) = (!literal)
            .then(|| parse_attachment_line(line).or_else(|| parse_markdown_blob_image_line(line)))
            .flatten()
        {
            flush_text(&mut text_buf, &mut blocks);
            blocks.push(block);
        } else {
            text_buf.push(line.to_owned());
        }
        offset += line.len() + 1;
    }
    flush_text(&mut text_buf, &mut blocks);

    blocks
}

/// Add a free-text chunk to `out`, generating [`ContentBlock::LinkPreview`]
/// entries for bare URLs while keeping the original prose intact. The
/// preview is supplemental UI; it must not remove bytes from the visible
/// message text because tests and users both expect round-trip text.
fn push_text_chunk(chunk: &str, out: &mut Vec<ContentBlock>, declared_markdown: bool) {
    let chunk = chunk.trim_matches('\n');
    if chunk.trim().is_empty() {
        return;
    }

    let urls = extract_bare_urls(chunk);
    let prose = chunk.to_owned();

    if !prose.is_empty() {
        if declared_markdown || looks_like_markdown(&prose) {
            let html = markdown_to_safe_html(&prose);
            out.push(ContentBlock::Markdown(html));
        } else {
            out.push(ContentBlock::Text(prose));
        }
    }

    for url in urls {
        out.push(ContentBlock::LinkPreview {
            url,
            title: None,
            description: None,
        });
    }
}

/// Recognise the `[Attachment: <blob_ref>]` marker emitted by the
/// composer drag-drop pipeline. Returns `None` for lines that do not
/// match so they can be funneled into the markdown path.
fn parse_attachment_line(line: &str) -> Option<ContentBlock> {
    let line = line.trim();
    if !line.starts_with(ATTACHMENT_MARKER_PREFIX) || !line.ends_with(ATTACHMENT_MARKER_SUFFIX) {
        return None;
    }
    // Strip prefix + trailing `]`.
    let inner = &line[ATTACHMENT_MARKER_PREFIX.len()..line.len() - 1];
    let blob_ref = inner.trim().to_owned();
    if blob_ref.is_empty() {
        return None;
    }

    let kind = classify_blob_ref(&blob_ref);
    Some(kind)
}

/// Recognise Markdown image lines emitted by rich editors when the image
/// target is one of our authenticated blob refs:
/// `![alt](ak:blob:sha256:...#image/png)`.
fn parse_markdown_blob_image_line(line: &str) -> Option<ContentBlock> {
    let line = line.trim();
    if !line.starts_with("![") || !line.ends_with(')') {
        return None;
    }
    let split = line.find("](")?;
    let alt = line[2..split].trim().to_owned();
    let blob_ref = line[split + 2..line.len() - 1].trim();
    // The SDK `BlobRef` newtype decides whether this target is a blob
    // reference: an `ak:blob:` prefix test also admits values
    // `common-ids.schema.json` rejects. The optional `#<media-type>` tail is a
    // local rendering hint appended by the composer, not part of the id, so it
    // is split off before validation.
    let canonical = blob_ref.split_once('#').map_or(blob_ref, |(id, _)| id);
    arkret_sdk::BlobRef::new(canonical.to_owned()).ok()?;
    match classify_blob_ref(blob_ref) {
        ContentBlock::Image { blob_ref, .. } => Some(ContentBlock::Image {
            blob_ref,
            alt: if alt.is_empty() { None } else { Some(alt) },
        }),
        other => Some(other),
    }
}

/// Map a blob ref to a [`ContentBlock`] using the extension hint that
/// may be embedded after the last `.` or `/` in the ref. coland's
/// canonical `ak:blob:<sha256>` form carries no extension, so the
/// classifier degrades gracefully into the generic `Attachment` block.
fn classify_blob_ref(blob_ref: &str) -> ContentBlock {
    let lower = blob_ref.to_ascii_lowercase();
    // Look at the last few characters for an extension hint. We
    // accept either a literal `.ext` suffix or a media-type fragment
    // like `ak:blob:abc#image/png` to keep the heuristic forgiving.
    if let Some(hash_idx) = lower.rfind('#') {
        let hint = &lower[hash_idx + 1..];
        if hint.starts_with("image/") {
            return ContentBlock::Image {
                blob_ref: blob_ref.to_owned(),
                alt: None,
            };
        }
        if hint.starts_with("video/") {
            return ContentBlock::Video {
                blob_ref: blob_ref.to_owned(),
                media_type: hint.to_owned(),
            };
        }
        if hint.starts_with("audio/") {
            return ContentBlock::Audio {
                blob_ref: blob_ref.to_owned(),
                media_type: hint.to_owned(),
            };
        }
        return ContentBlock::Attachment {
            blob_ref: blob_ref.to_owned(),
            media_type: Some(hint.to_owned()),
        };
    }

    // Fall back to extension sniffing.
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" => ContentBlock::Image {
            blob_ref: blob_ref.to_owned(),
            alt: None,
        },
        "mp4" | "webm" | "mov" | "mkv" => ContentBlock::Video {
            blob_ref: blob_ref.to_owned(),
            media_type: format!("video/{ext}"),
        },
        "mp3" | "wav" | "ogg" | "flac" | "m4a" => ContentBlock::Audio {
            blob_ref: blob_ref.to_owned(),
            media_type: format!("audio/{ext}"),
        },
        _ => ContentBlock::Attachment {
            blob_ref: blob_ref.to_owned(),
            media_type: None,
        },
    }
}

/// Return bare `http(s)://` URLs found in `chunk` in source order.
/// Trailing punctuation is excluded from the preview URL but remains in
/// the original visible text.
fn extract_bare_urls(chunk: &str) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let mut skip_until = 0;
    for (event, range) in MdParser::new_ext(chunk, markdown_options()).into_offset_iter() {
        if range.start < skip_until {
            continue;
        }
        match event {
            Event::Start(
                Tag::CodeBlock(_) | Tag::HtmlBlock | Tag::Link { .. } | Tag::Image { .. },
            ) => {
                skip_until = range.end;
            }
            Event::Text(text) => {
                for token in text.split_whitespace().filter(|token| is_bare_url(token)) {
                    urls.push(strip_trailing_punct(token).to_owned());
                }
            }
            _ => {}
        }
    }
    urls
}

fn is_bare_url(token: &str) -> bool {
    let stripped = strip_trailing_punct(token);
    (stripped.starts_with("http://") || stripped.starts_with("https://"))
        && stripped.len() > 10
        && !stripped.contains('<')
        && !stripped.contains('>')
}

fn strip_trailing_punct(s: &str) -> &str {
    s.trim_end_matches(['.', ',', ')', ']', '!', '?', ';', ':'])
}

pub(crate) fn blob_ref_media_type_hint(blob_ref: &str) -> Option<String> {
    let lower = blob_ref.to_ascii_lowercase();
    if let Some(hash_idx) = lower.rfind('#') {
        let hint = &lower[hash_idx + 1..];
        if hint.contains('/') {
            return Some(hint.to_owned());
        }
    }
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "png" => Some("image/png".to_owned()),
        "jpg" | "jpeg" => Some("image/jpeg".to_owned()),
        "gif" => Some("image/gif".to_owned()),
        "webp" => Some("image/webp".to_owned()),
        "bmp" => Some("image/bmp".to_owned()),
        "svg" => Some("image/svg+xml".to_owned()),
        "mp4" => Some("video/mp4".to_owned()),
        "webm" => Some("video/webm".to_owned()),
        "mp3" => Some("audio/mpeg".to_owned()),
        "wav" => Some("audio/wav".to_owned()),
        "ogg" => Some("audio/ogg".to_owned()),
        _ => None,
    }
}

/// Cheap heuristic — does this prose chunk look like markdown? We
/// fall back to plain text when none of the common markers appear so
/// that simple "hi there" messages don't get wrapped in `<p>` markup
/// they didn't ask for.
fn looks_like_markdown(prose: &str) -> bool {
    MdParser::new_ext(prose, markdown_options()).any(|event| match event {
        Event::Start(tag) => !matches!(tag, Tag::Paragraph),
        Event::Code(_) | Event::Rule | Event::HardBreak | Event::TaskListMarker(_) => true,
        _ => false,
    })
}

/// Render markdown to HTML with pulldown-cmark, escaping any raw HTML
/// the source tried to smuggle through.
///
/// pulldown-cmark 0.10 follows CommonMark and emits `Event::Html` /
/// `Event::InlineHtml` for any embedded `<tag>…</tag>` it finds. Since
/// the rendered HTML is handed to `dangerous_inner_html` we cannot let
/// arbitrary `<script>` / `<iframe>` / event-handler attributes
/// through — so we map those events into their text-escaped form
/// before `push_html` writes them out.
/// Returns a URL that is safe to place in an `href`, neutralising
/// dangerous schemes by rewriting them to `#`.
///
/// Stored content can smuggle a scripting payload through a markdown
/// link like `[click](javascript:alert(1))`. Since the rendered HTML is
/// handed to `dangerous_inner_html` (markdown path) or used directly in
/// an `href` (link-preview path), an unfiltered `javascript:` /
/// `data:` / `vbscript:` scheme would execute on click — a stored XSS.
///
/// Policy:
/// - allow `http:` / `https:` / `mailto:` (case-insensitive),
/// - allow relative links (no scheme at all — e.g. `/foo`, `./bar`, `#seal`, `foo/baz`),
/// - reject anything else by returning `#`.
///
/// Leading ASCII whitespace and control characters are stripped before
/// the scheme is examined, matching the browser's own lenient URL
/// parsing (a payload like `\tjava\nscript:…` must not slip through).
pub(super) fn sanitize_link_url(url: &str) -> CowStr<'static> {
    if is_safe_link_url(url) {
        CowStr::from(url.to_owned())
    } else {
        CowStr::from("#")
    }
}

/// Core scheme allow-list check shared by the markdown and link-preview
/// paths. See [`sanitize_link_url`] for the policy.
fn is_safe_link_url(url: &str) -> bool {
    // Mirror the browser's tolerance: ignore leading ASCII whitespace
    // and C0 control characters (tab/newline/etc.) that an attacker can
    // sprinkle inside the scheme to dodge a naive prefix check.
    let trimmed: String = url
        .chars()
        .filter(|c| !(c.is_ascii_whitespace() || c.is_control()))
        .collect();

    // Find the scheme delimiter. A URL has a scheme only when a `:`
    // appears before the first `/`, `?` or `#` — otherwise the `:` is
    // part of a relative path (e.g. `foo:bar` is a scheme, but
    // `./a:b` is not because `/` comes first).
    let scheme_end = trimmed.find(':');
    let path_start = trimmed.find(['/', '?', '#']).unwrap_or(usize::MAX);

    match scheme_end {
        Some(idx) if idx < path_start => {
            let scheme = trimmed[..idx].to_ascii_lowercase();
            matches!(scheme.as_str(), "http" | "https" | "mailto")
        }
        // No scheme (relative link) — safe.
        _ => true,
    }
}

fn markdown_options() -> Options {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_TASKLISTS);
    opts.insert(Options::ENABLE_FOOTNOTES);
    opts
}

pub(crate) fn markdown_to_safe_html(src: &str) -> String {
    let parser = MdParser::new_ext(src, markdown_options()).map(|event| match event {
        // Convert raw HTML to plain text. `push_html` already escapes
        // text events through `escape_html_body_text`, so we hand it
        // the raw source and let it do the encoding once. This keeps
        // `<script>alert(1)</script>` rendering as the literal
        // characters instead of executing.
        Event::Html(raw) => Event::Text(CowStr::from(raw.into_string())),
        Event::InlineHtml(raw) => Event::Text(CowStr::from(raw.into_string())),
        // Scrub the destination scheme so a `[x](javascript:…)` link
        // cannot smuggle a stored-XSS payload into the `href`.
        Event::Start(Tag::Link {
            link_type,
            dest_url,
            title,
            id,
        }) => Event::Start(Tag::Link {
            link_type,
            dest_url: sanitize_link_url(&dest_url),
            title,
            id,
        }),
        // Never emit `<img>` for markdown image syntax. An auto-loading
        // remote image leaks the reader's IP address, user agent and
        // read time to the host the sender picked — a read-receipt side
        // channel that bypasses E2EE. Authenticated `ak:blob:` images
        // are handled upstream by `parse_markdown_blob_image_line`;
        // everything that reaches this path is demoted to a plain link
        // (click-to-open) whose destination goes through the same
        // scheme allow-list as ordinary links.
        Event::Start(Tag::Image {
            link_type,
            dest_url,
            title,
            id,
        }) => Event::Start(Tag::Link {
            link_type,
            dest_url: sanitize_link_url(&dest_url),
            title,
            id,
        }),
        Event::End(TagEnd::Image) => Event::End(TagEnd::Link),
        other => other,
    });

    let mut out = String::with_capacity(src.len() + 32);
    md_html::push_html(&mut out, parser);
    add_link_target(out)
}

/// Inject `target="_blank" rel="noopener noreferrer"` into the anchors
/// pulldown-cmark emits.
///
/// `push_html` writes bare `<a href="…">` tags with no target. Inside the
/// app's webview a bare external anchor either navigates the whole SPA away
/// (blowing up the session) or is swallowed entirely, so a saved
/// description's links look styled but do nothing on click. The
/// link-preview path already opens in a new tab with `noopener`; mirror
/// that here so inline markdown links are actually navigable and can't
/// reach back into the opener (`window.opener` reverse-tabnabbing).
///
/// In-page fragment anchors (footnote references / back-references emitted
/// by `ENABLE_FOOTNOTES`) start with `#` and must stay in the document, so
/// they are left untouched.
fn add_link_target(html: String) -> String {
    const NEEDLE: &str = "<a href=\"";
    const INJECT: &str = "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"";

    if !html.contains(NEEDLE) {
        return html;
    }

    let mut out = String::with_capacity(html.len() + 64);
    let mut rest = html.as_str();
    while let Some(idx) = rest.find(NEEDLE) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + NEEDLE.len()..];
        // Footnote anchors point in-page (`href="#…"`) — keep them local.
        if after.starts_with('#') {
            out.push_str(NEEDLE);
        } else {
            out.push_str(INJECT);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Render the protocol-declared, sanitized content without HTML injection.
pub fn render_blocks(scope: &Scope, context: Rc<InksonContext>, blocks: &[ContentBlock]) -> View {
    widgets::stack(
        "content-blocks",
        blocks
            .iter()
            .cloned()
            .map(|block| render_single_block(scope, context.clone(), block))
            .collect(),
    )
}

fn render_single_block(scope: &Scope, context: Rc<InksonContext>, block: ContentBlock) -> View {
    match block {
        ContentBlock::Text(value) => widgets::paragraph("content-block-text", value),
        ContentBlock::Markdown(html) => Box::new(
            view()
                .class("content-block-markdown")
                .fill(super::semantic::html(&html)),
        ),
        ContentBlock::Image { blob_ref, alt } => {
            let alt = alt.unwrap_or_else(|| blob_ref.clone());
            super::authenticated_blob_image(scope, context, blob_ref, alt)
        }
        ContentBlock::Video {
            blob_ref,
            media_type,
        } => super::blob_widgets::media(scope, context, blob_ref, media_type, true),
        ContentBlock::Audio {
            blob_ref,
            media_type,
        } => super::blob_widgets::media(scope, context, blob_ref, media_type, false),
        ContentBlock::CodeBlock { lang, code } => {
            let copy = code.clone();
            widgets::stack(
                "content-block-code",
                vec![
                    Box::new(
                        text()
                            .kind(TextKind::Code)
                            .class(format!(
                                "content-code lang-{}",
                                lang.unwrap_or_else(|| "plain".into())
                            ))
                            .style(Style::new().white_space(WhiteSpace::PreWrap))
                            .content(code),
                    ),
                    Box::new(
                        sapid::button()
                            .unstyled()
                            .class("secondary content-block-code-copy")
                            .label(context.translated(scope, "content.code.copy"))
                            .on_press(move || {
                                crate::components::mls_backup_prompt::copy_text_to_clipboard(&copy)
                            }),
                    ),
                ],
            )
        }
        ContentBlock::LinkPreview {
            url,
            title,
            description,
        } => {
            let href = sanitize_link_url(&url).to_string();
            let title = title.unwrap_or_else(|| url.clone());
            #[cfg(target_arch = "wasm32")]
            let preview_link: View = Box::new(
                sapid::anchor()
                    .unstyled()
                    .class("content-block-link-preview-title")
                    .href(href)
                    .label(title)
                    .open_in(glory::render::LinkOpen::NewContext),
            );
            #[cfg(not(target_arch = "wasm32"))]
            let preview_link: View = Box::new(
                link()
                    .class("sapid-anchor content-block-link-preview-title")
                    .target(href.clone())
                    .label(title)
                    .semantics(Some(Box::new(glory::render::Semantics {
                        link_open: Some(glory::render::LinkOpen::Current),
                        link_request: true,
                        ..Default::default()
                    })))
                    .on(
                        glory::render::EventKind::Activate,
                        super::external_link::activation(scope, href),
                    ),
            );
            let mut children = vec![
                preview_link,
                widgets::paragraph("content-block-link-preview-url muted", url),
            ];
            if let Some(description) = description {
                children.push(widgets::paragraph(
                    "content-block-link-preview-description",
                    description,
                ));
            }
            widgets::stack("content-block-link-preview", children)
        }
        ContentBlock::Attachment {
            blob_ref,
            media_type,
        } => super::blob_widgets::download(
            scope,
            context,
            blob_ref,
            media_type.unwrap_or_else(|| "application/octet-stream".into()),
        ),
        ContentBlock::LongText {
            blob_ref,
            fallback,
            markdown,
        } => super::blob_widgets::long_text(scope, context, blob_ref, fallback, markdown),
        ContentBlock::Unknown(value) => Box::new(
            text()
                .kind(TextKind::Code)
                .class("content-block-unknown")
                .style(Style::new().white_space(WhiteSpace::PreWrap))
                .content(value),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_message_body_handles_plain_text() {
        let blocks = parse_message_body("hello world");
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Text(t) => assert_eq!(t, "hello world"),
            other => panic!("expected Text, got {other:?}"),
        }
    }

    #[test]
    fn parse_message_body_returns_empty_for_blank_input() {
        assert!(parse_message_body("").is_empty());
        assert!(parse_message_body("   \n\n  ").is_empty());
    }

    #[test]
    fn parse_message_body_extracts_markdown_headings() {
        let body = "# Title\n\nsome **bold** body";
        let blocks = parse_message_body(body);
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Markdown(html) => {
                assert!(html.contains("<h1>"), "missing <h1> in {html}");
                assert!(html.contains("<strong>"), "missing <strong> in {html}");
            }
            other => panic!("expected Markdown, got {other:?}"),
        }
    }

    #[test]
    fn parse_message_body_recognizes_attachment_marker_image_extension() {
        let body = "look at this:\n[Attachment: ak:blob:abcdef.png]";
        let blocks = parse_message_body(body);
        assert_eq!(blocks.len(), 2, "blocks: {blocks:?}");
        match &blocks[1] {
            ContentBlock::Image { blob_ref, .. } => {
                assert_eq!(blob_ref, "ak:blob:abcdef.png");
            }
            other => panic!("expected Image, got {other:?}"),
        }
    }

    #[test]
    fn parse_message_body_recognizes_attachment_marker_video_extension() {
        let blocks = parse_message_body("[Attachment: ak:blob:cafefade.mp4]");
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Video {
                blob_ref,
                media_type,
            } => {
                assert_eq!(blob_ref, "ak:blob:cafefade.mp4");
                assert_eq!(media_type, "video/mp4");
            }
            other => panic!("expected Video, got {other:?}"),
        }
    }

    #[test]
    fn parse_message_body_recognizes_attachment_marker_audio_extension() {
        let blocks = parse_message_body("[Attachment: ak:blob:deadbeef.mp3]");
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Audio { media_type, .. } => {
                assert_eq!(media_type, "audio/mp3");
            }
            other => panic!("expected Audio, got {other:?}"),
        }
    }

    #[test]
    fn parse_message_body_recognizes_media_type_hint_fragment() {
        let blocks = parse_message_body("[Attachment: ak:blob:abc#image/png]");
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Image { blob_ref, .. } => {
                assert_eq!(blob_ref, "ak:blob:abc#image/png");
            }
            other => panic!("expected Image (from media-type hint), got {other:?}"),
        }
    }

    /// Only a canonical `BlobRef` target is lifted out of Markdown: the
    /// `#<media-type>` tail is a local rendering hint, and an `ak:blob:` value
    /// the SDK newtype rejects stays ordinary Markdown.
    #[test]
    fn parse_message_body_recognizes_markdown_blob_image() {
        let target = format!("ak:blob:sha256:{}#image/png", "ab".repeat(32));
        let blocks = parse_message_body(&format!("![Launch image]({target})"));
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Image { blob_ref, alt } => {
                assert_eq!(blob_ref, &target);
                assert_eq!(alt.as_deref(), Some("Launch image"));
            }
            other => panic!("expected Image (from markdown blob image), got {other:?}"),
        }

        let blocks = parse_message_body("![Launch image](ak:blob:abc#image/png)");
        assert!(
            !blocks
                .iter()
                .any(|block| matches!(block, ContentBlock::Image { .. })),
            "a non-canonical blob ref must not become an Image block: {blocks:?}"
        );
    }

    #[test]
    fn parse_message_body_extracts_bare_url_as_link_preview() {
        let body = "check this https://example.com/post out";
        let blocks = parse_message_body(body);
        assert!(
            blocks
                .iter()
                .any(|b| matches!(b, ContentBlock::Text(text) if text == body)),
            "visible text did not preserve original body: {blocks:?}"
        );
        assert!(
            blocks.iter().any(|b| matches!(
                b,
                ContentBlock::LinkPreview { url, .. } if url == "https://example.com/post"
            )),
            "no LinkPreview block in {blocks:?}"
        );
    }

    #[test]
    fn parse_message_body_falls_back_to_attachment_for_unhinted_blob() {
        let blocks = parse_message_body("[Attachment: ak:blob:opaque-no-extension]");
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Attachment {
                blob_ref,
                media_type,
            } => {
                assert_eq!(blob_ref, "ak:blob:opaque-no-extension");
                assert!(media_type.is_none());
            }
            other => panic!("expected Attachment, got {other:?}"),
        }
    }

    #[test]
    fn parse_message_body_falls_back_to_unknown_for_unrecognized_attachment() {
        // Malformed marker — missing closing bracket. The parser
        // should leave it as plain text so the user can still see what
        // was sent (and not silently swallow the payload).
        let blocks = parse_message_body("[Attachment: ak:blob:bad");
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            ContentBlock::Text(t) => assert!(t.contains("Attachment")),
            other => panic!("expected Text fallback, got {other:?}"),
        }
    }

    #[test]
    fn parse_message_body_handles_mixed_content_round_trip() {
        let body = concat!(
            "# Heading\n",
            "\n",
            "see https://example.com/ref for context\n",
            "[Attachment: ak:blob:photo.jpg]\n",
            "[Attachment: ak:blob:clip.mp4]\n",
            "plain trailing line\n",
        );
        let blocks = parse_message_body(body);
        // Expect: Markdown (heading) + LinkPreview + Image + Video +
        // (Text or Markdown for trailing line). We don't pin the
        // exact count to avoid brittleness — assert the variants we
        // care about appear at least once.
        let has_markdown = blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::Markdown(_)));
        let has_link = blocks.iter().any(
            |b| matches!(b, ContentBlock::LinkPreview { url, .. } if url.starts_with("https://")),
        );
        let has_image = blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::Image { .. }));
        let has_video = blocks
            .iter()
            .any(|b| matches!(b, ContentBlock::Video { .. }));
        assert!(has_markdown, "missing Markdown: {blocks:?}");
        assert!(has_link, "missing LinkPreview: {blocks:?}");
        assert!(has_image, "missing Image: {blocks:?}");
        assert!(has_video, "missing Video: {blocks:?}");
    }

    #[test]
    fn markdown_to_safe_html_escapes_raw_html() {
        // ENABLE_RAW_HTML is deliberately off, so a `<script>` tag in
        // the source must be escaped rather than passed through.
        let html = markdown_to_safe_html("<script>alert(1)</script>");
        assert!(
            !html.contains("<script>"),
            "raw HTML leaked through: {html}"
        );
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn bare_previews_only_use_prose() {
        let prose = "    https://a.example/indented\n\n`https://a.example/inline` [https://a.example/link](https://a.example/target) https://a.example/plain";
        assert_eq!(extract_bare_urls(prose), vec!["https://a.example/plain"]);
    }

    #[test]
    fn extract_bare_urls_strips_trailing_punctuation_for_preview_only() {
        let urls = extract_bare_urls("visit https://example.com/foo, please");
        assert_eq!(urls, vec!["https://example.com/foo".to_owned()]);
    }

    #[test]
    fn parse_message_body_preserves_url_and_closing_punctuation_in_text() {
        let body = "hub: https://corp.example/onboarding)";
        let blocks = parse_message_body(body);
        assert!(
            blocks
                .iter()
                .any(|b| matches!(b, ContentBlock::Text(text) if text == body)),
            "visible text did not preserve punctuation: {blocks:?}"
        );
        assert!(
            blocks.iter().any(|b| matches!(
                b,
                ContentBlock::LinkPreview { url, .. } if url == "https://corp.example/onboarding"
            )),
            "preview URL should drop the closing parenthesis: {blocks:?}"
        );
    }

    #[test]
    fn sanitize_link_url_allows_safe_schemes_and_relative_links() {
        assert_eq!(
            sanitize_link_url("https://example.com/x").as_ref(),
            "https://example.com/x"
        );
        assert_eq!(
            sanitize_link_url("http://example.com").as_ref(),
            "http://example.com"
        );
        assert_eq!(
            sanitize_link_url("mailto:a@example.com").as_ref(),
            "mailto:a@example.com"
        );
        // Relative links (no scheme) must pass through unchanged.
        assert_eq!(sanitize_link_url("/foo/bar").as_ref(), "/foo/bar");
        assert_eq!(sanitize_link_url("./rel").as_ref(), "./rel");
        assert_eq!(sanitize_link_url("#seal").as_ref(), "#seal");
        assert_eq!(sanitize_link_url("foo/baz").as_ref(), "foo/baz");
    }

    #[test]
    fn sanitize_link_url_neutralises_dangerous_schemes() {
        assert_eq!(sanitize_link_url("javascript:alert(1)").as_ref(), "#");
        // Case-insensitive.
        assert_eq!(sanitize_link_url("JavaScript:alert(1)").as_ref(), "#");
        assert_eq!(sanitize_link_url("data:text/html,<script>").as_ref(), "#");
        assert_eq!(sanitize_link_url("vbscript:msgbox(1)").as_ref(), "#");
        // Leading whitespace / control chars must not let it slip past.
        assert_eq!(sanitize_link_url("  javascript:alert(1)").as_ref(), "#");
        assert_eq!(sanitize_link_url("java\tscript:alert(1)").as_ref(), "#");
        assert_eq!(sanitize_link_url("java\nscript:alert(1)").as_ref(), "#");
    }

    #[test]
    fn markdown_to_safe_html_neutralises_javascript_link() {
        let html = markdown_to_safe_html("[click](javascript:alert(1))");
        assert!(
            !html.to_ascii_lowercase().contains("javascript:"),
            "javascript: scheme leaked into href: {html}"
        );
        assert!(
            html.contains("href=\"#\""),
            "expected neutralised href: {html}"
        );
    }

    #[test]
    fn markdown_to_safe_html_neutralises_data_link() {
        let html = markdown_to_safe_html("[x](data:text/html,<script>alert(1)</script>)");
        assert!(
            !html.contains("href=\"data:"),
            "data: scheme leaked into href: {html}"
        );
        assert!(
            html.contains("href=\"#\""),
            "expected neutralised href: {html}"
        );
    }

    #[test]
    fn markdown_to_safe_html_demotes_remote_images_to_links() {
        // A remote `<img>` would auto-load on render and leak the
        // reader's IP / read time to the sender-chosen host, so image
        // syntax must come out as a click-to-open link instead.
        let html = markdown_to_safe_html("look ![tracker](https://attacker.example/t.png) here");
        assert!(!html.contains("<img"), "remote <img> leaked: {html}");
        assert!(
            html.contains("href=\"https://attacker.example/t.png\""),
            "expected demoted link: {html}"
        );
        assert!(html.contains("tracker"), "alt text lost: {html}");
    }

    #[test]
    fn markdown_to_safe_html_neutralises_dangerous_image_schemes() {
        let html = markdown_to_safe_html("![x](javascript:alert(1))");
        assert!(!html.contains("<img"), "image tag leaked: {html}");
        assert!(
            !html.to_ascii_lowercase().contains("javascript:"),
            "javascript: scheme leaked: {html}"
        );
        assert!(
            html.contains("href=\"#\""),
            "expected neutralised href: {html}"
        );
    }

    #[test]
    fn markdown_to_safe_html_preserves_http_and_relative_links() {
        let http = markdown_to_safe_html("[x](https://example.com/p)");
        assert!(
            http.contains("href=\"https://example.com/p\""),
            "http link mangled: {http}"
        );
        let rel = markdown_to_safe_html("[x](/local/path)");
        assert!(
            rel.contains("href=\"/local/path\""),
            "relative link mangled: {rel}"
        );
    }

    #[test]
    fn markdown_to_safe_html_opens_links_in_new_tab() {
        // A saved link must be clickable after render: open in a new tab
        // with `noopener` so it neither blows up the SPA nor reaches back
        // into the opener.
        let http = markdown_to_safe_html("[docs](https://example.com/p)");
        assert!(
            http.contains("target=\"_blank\""),
            "missing target on external link: {http}"
        );
        assert!(
            http.contains("rel=\"noopener noreferrer\""),
            "missing rel on external link: {http}"
        );
        assert!(
            http.contains("href=\"https://example.com/p\""),
            "href mangled: {http}"
        );
        // Relative links get the same treatment.
        let rel = markdown_to_safe_html("[local](/wasm/coauth-frontend.js)");
        assert!(
            rel.contains("target=\"_blank\""),
            "relative link missing target: {rel}"
        );
        assert!(
            rel.contains("href=\"/wasm/coauth-frontend.js\""),
            "relative href mangled: {rel}"
        );
    }

    #[test]
    fn add_link_target_leaves_footnote_anchors_in_page() {
        // Footnote refs/backrefs point in-page; they must not be hijacked
        // into a new tab.
        let html = markdown_to_safe_html("text with a footnote[^1]\n\n[^1]: the note");
        assert!(
            html.contains("href=\"#"),
            "expected a fragment anchor: {html}"
        );
        // No fragment anchor should carry target="_blank".
        for piece in html.split("<a ").skip(1) {
            if piece.starts_with("href=\"#") {
                assert!(
                    !piece.starts_with("href=\"#\" target"),
                    "footnote anchor was hijacked: {html}"
                );
            }
        }
        // Specifically: the injected sequence must never precede a `#` href.
        assert!(
            !html.contains("rel=\"noopener noreferrer\" href=\"#"),
            "footnote anchor got target/rel: {html}"
        );
    }

    #[test]
    fn looks_like_markdown_detects_common_markers() {
        assert!(looks_like_markdown("# heading"));
        assert!(looks_like_markdown("**bold**"));
        assert!(looks_like_markdown("- item"));
        assert!(looks_like_markdown("[link](https://example.com)"));
        assert!(looks_like_markdown("~~removed~~"));
        assert!(looks_like_markdown("| a | b |\n| --- | --- |\n| 1 | 2 |"));
        assert!(looks_like_markdown("    indented code\n"));
        assert!(!looks_like_markdown("just plain prose"));
    }

    #[test]
    fn markdown_preview_preserves_indentation_and_hard_break_spaces() {
        let source = "    indented code\n\nfirst  \nsecond\n";
        for blocks in [
            parse_local_preview_body(source),
            parse_message_body_with_format(source, Some(arkret_sdk::TextFormat::Markdown)),
        ] {
            let ContentBlock::Markdown(html) = &blocks[0] else {
                panic!("Markdown expected");
            };
            assert!(
                html.contains("<pre><code>indented code\n</code></pre>"),
                "{html}"
            );
            assert!(html.contains("first<br />\nsecond"), "{html}");
        }
    }

    #[test]
    fn blob_images_in_literal_blocks_never_become_authenticated_image_requests() {
        let image = format!("![image](ak:blob:sha256:{}#image/png)", "0".repeat(64));
        for source in [
            format!("```markdown\n{image}\n```"),
            format!("    {image}\n"),
            format!("<!--\n{image}\n-->"),
        ] {
            let blocks =
                parse_message_body_with_format(&source, Some(arkret_sdk::TextFormat::Markdown));
            assert_eq!(blocks.len(), 1);
            let ContentBlock::Markdown(html) = &blocks[0] else {
                panic!("literal block must remain Markdown: {source:?}; {blocks:?}");
            };
            assert!(html.contains("![image]"));
            assert!(!html.contains("<img"));
        }
    }

    #[test]
    fn protocol_plain_and_missing_formats_never_guess_markdown() {
        for body in [
            "**literal**",
            "# literal",
            "[x](javascript:alert(1))",
            "<script>alert(1)</script>",
        ] {
            assert_eq!(
                parse_message_body_with_format(body, Some(arkret_sdk::TextFormat::Plain)),
                vec![ContentBlock::Text(body.to_owned())]
            );
            assert_eq!(
                parse_message_body_with_format(body, None),
                vec![ContentBlock::Text(body.to_owned())]
            );
        }
    }

    #[test]
    fn declared_markdown_uses_the_sanitized_renderer() {
        let body = "# Heading\n\n- item\n\n[x](javascript:alert(1))\n\n```rs\nfn main() {}\n```\n\n<script>alert(1)</script>";
        let blocks = parse_message_body_with_format(body, Some(arkret_sdk::TextFormat::Markdown));
        let ContentBlock::Markdown(html) = &blocks[0] else {
            panic!("declared markdown did not enter the markdown renderer");
        };
        assert!(html.contains("<h1>Heading</h1>"));
        assert!(html.contains("<li>item</li>"));
        assert!(html.contains("<pre><code class=\"language-rs\">"));
        assert!(html.contains("href=\"#\""));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn unsupported_prosemirror_uses_the_literal_fallback() {
        assert_eq!(
            parse_message_body_with_format(
                "**fallback**",
                Some(arkret_sdk::TextFormat::ProsemirrorJson),
            ),
            vec![ContentBlock::Text("**fallback**".to_owned())]
        );
    }

    #[test]
    fn long_text_marker_round_trips_as_a_typed_render_block() {
        let marker = encode_long_text_marker(
            &format!("ak:blob:sha256:{}", "a".repeat(64)),
            "fallback",
            "markdown",
        )
        .unwrap();
        assert!(matches!(
            parse_message_body(&marker).as_slice(),
            [ContentBlock::LongText {
                fallback,
                markdown: true,
                ..
            }] if fallback == "fallback"
        ));
    }
}
