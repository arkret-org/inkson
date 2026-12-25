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
    let target = format!("{}#image/png", arkret_sdk::BlobRef::from_sha256([0xab; 32]));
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
    let has_link = blocks
        .iter()
        .any(|b| matches!(b, ContentBlock::LinkPreview { url, .. } if url.starts_with("https://")));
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
    let image = format!(
        "![image]({}#image/png)",
        arkret_sdk::BlobRef::from_sha256([0; 32])
    );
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
        arkret_sdk::BlobRef::from_sha256([0xaa; 32]).as_str(),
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
