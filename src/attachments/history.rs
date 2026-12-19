//! Original-authenticated attachment reads using history-only content roots.

use arkret_models_crypto::{AttachmentContentKeyContext, EncryptedAttachment};
use arkret_sdk::http_client::own_station_results::OwnStationStateClient;

/// Both sources stay bound to the live own-Station session. Local key
/// possession and a rendered descriptor are never original-read authority.
pub(crate) async fn read_attachment_key(
    source: &OwnStationStateClient,
    state: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    original: &garth::own_station_results::OwnStationWindowDependency,
    expected: &arkret_sdk::ContentBlock,
    descriptor: &EncryptedAttachment,
) -> anyhow::Result<(
    AttachmentContentKeyContext,
    arkret_models_crypto::ContentRootContext,
    zeroize::Zeroizing<[u8; 32]>,
)> {
    anyhow::ensure!(
        source.session()?.account_id() == account
            && original.session()?.account_id() == account
            && source.session()? == original.session()?,
        "attachment original belongs to another reader session"
    );
    ensure_reader(state, account)?;
    let event = &original.full()?.event;
    anyhow::ensure!(
        matches!(
            event.kind,
            arkret_sdk::EventKind::MessageCreate | arkret_sdk::EventKind::MessageRevise
        ),
        "attachment source is not a message original"
    );
    let key = crate::mls::history_exchange::read_attachment_key(
        source,
        state,
        account,
        device,
        original.full()?,
        expected,
        descriptor,
    )
    .await?;
    original.full()?;
    source.check_session()?;
    ensure_reader(state, account)?;
    Ok(key)
}

fn ensure_reader(
    state: &crate::runtime::input::StateStoreHandle,
    account: &arkret_sdk::AccountId,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        state.read(|store| store.active_authority().as_ref() == Some(account)
            && !store.current_reset_required()),
        "attachment reader changed"
    );
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn whole_file_receive_uses_the_authenticated_parent_and_rejects_substitution() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
                .unwrap();
        let receive = &fixture["attachment_key_receive"];
        let root = serde_json::from_value(fixture["kat"]["root_context"].clone()).unwrap();
        let parent =
            arkret_sdk::ContentBlock::from_value(receive["parent_plaintext"].clone()).unwrap();
        parent.validate_media_carrier(true).unwrap();
        assert_eq!(parent.parts.len(), 2);
        for (index, part) in parent.parts.iter().enumerate() {
            let object = &receive["objects"][index];
            let descriptor = part.rendered_encrypted_attachment().unwrap().unwrap();
            require_original_descriptor(&parent, part, &descriptor).unwrap();
            let key: [u8; 32] = hex::decode(object["key_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let mut ciphertext = arkret_canonical::base64url_decode(
                object["ciphertext_base64url"].as_str().unwrap(),
            )
            .unwrap();
            let open = |bytes: &[u8]| {
                arkret_crypto::blob_aead::open_whole_file_attachment(
                    bytes,
                    &descriptor,
                    &key,
                    &root,
                )
            };
            assert_eq!(
                hex::encode(open(&ciphertext).unwrap().0),
                object["plaintext_hex"].as_str().unwrap()
            );
            ciphertext[0] ^= 1;
            assert!(open(&ciphertext).is_err());
        }
    }

    #[test]
    fn descriptor_and_rendered_content_must_both_match_the_original() {
        // This isolates original-content selection, not Native authorization.
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
                .unwrap();
        let source: arkret_models_crypto::ContentContext =
            serde_json::from_value::<arkret_models_crypto::ContentKdfContext>(
                fixture["kat"]["content_context"].clone(),
            )
            .unwrap()
            .resolve(serde_json::from_value(fixture["kat"]["root_context"].clone()).unwrap())
            .unwrap();
        let context = AttachmentContentKeyContext {
            effective_scope: source.root_context.effective_scope.clone(),
            genesis_event_ref: source.root_context.genesis_event_ref.clone(),
            epoch: source.root_context.epoch,
            scheme: arkret_crypto::blob_aead::SCHEME_STREAM.into(),
            encryption_algorithm: arkret_crypto::blob_aead::ALG_STREAM_XCHACHA.into(),
            content_key_salt: arkret_models_crypto::AttachmentContentKeySalt::from_bytes([81; 32]),
            producer: source.producer.clone(),
        };
        let reference = source.root_context.group_state_ref;
        let parameters = arkret_crypto::blob_aead::StreamEncryptParams {
            key_ref: arkret_models_crypto::EncryptedAttachmentKeyRef {
                algorithm: arkret_models_crypto::EncryptedAttachmentKeyAlgorithm::Mls,
                group_state_ref: arkret_models_crypto::EncryptedAttachmentGroupStateRef::Event(
                    reference.clone(),
                ),
            },
            content_context: context.clone(),
            digest_suite: arkret_sdk::DigestSuite::Sha256,
            media_type: "application/octet-stream".into(),
            segment_bytes: 262144,
        };
        let (_, descriptor) = arkret_crypto::blob_aead::encrypt_stream(
            b"original",
            &[82; 32],
            &parameters,
            &|candidate: &arkret_models_crypto::EncryptedAttachmentGroupStateRef| {
                (candidate.event_id().ok().as_ref() == Some(&reference)).then(|| {
                    arkret_crypto::blob_aead::ResolvedAttachmentGroupState {
                        effective_scope: context.effective_scope.clone(),
                        genesis_event_ref: context.genesis_event_ref.clone(),
                        epoch: context.epoch,
                    }
                })
            },
        )
        .unwrap();
        let expected = crate::attachments::content_for_attachment(
            "original.bin",
            "application/octet-stream",
            8,
            descriptor.blob_ref(),
            Some(&descriptor),
        )
        .unwrap();
        let original = arkret_sdk::ContentBlock::new(arkret_sdk::ContentBlockKind::Composite, "")
            .with_part(arkret_sdk::ContentBlock::markdown_text("original caption"))
            .with_part(expected.clone());
        require_original_descriptor(&original, &expected, &descriptor).unwrap();
        let card = arkret_sdk::ContentBlock::from_value(serde_json::json!({
            "kind":"ak.content.forwarded","body":"snapshot","forwarded":{"forwarded_messages":[{"snapshot_content":original}]}
        })).unwrap();
        require_original_descriptor(&card, &expected, &descriptor).unwrap();
        let mut substituted = expected.clone();
        substituted.body = "a different rendered attachment".into();
        assert!(require_original_descriptor(&original, &substituted, &descriptor).is_err());
        let mut substituted = descriptor.clone();
        let EncryptedAttachment::Stream(stream) = &mut substituted else {
            unreachable!()
        };
        stream.media_type = "text/plain".into();
        assert!(require_original_descriptor(&original, &expected, &substituted).is_err());
        assert!(
            require_original_descriptor(
                &arkret_sdk::ContentBlock::markdown_text("unrelated original"),
                &expected,
                &descriptor
            )
            .is_err()
        );
    }
}

pub(crate) fn require_original_descriptor(
    original: &arkret_sdk::ContentBlock,
    expected: &arkret_sdk::ContentBlock,
    descriptor: &EncryptedAttachment,
) -> anyhow::Result<()> {
    fn contains(original: &arkret_sdk::ContentBlock, expected: &arkret_sdk::ContentBlock) -> bool {
        original == expected
            || original.parts.iter().any(|part| contains(part, expected))
            || (original.kind == arkret_sdk::ContentBlockKind::Forwarded
                && original
                    .extra
                    .get("forwarded")
                    .and_then(|bundle| bundle["forwarded_messages"].as_array())
                    .is_some_and(|entries| {
                        entries.iter().any(|entry| {
                            arkret_sdk::ContentBlock::from_value(entry["snapshot_content"].clone())
                                .is_ok_and(|snapshot| contains(&snapshot, expected))
                        })
                    }))
    }
    anyhow::ensure!(
        contains(original, expected)
            && expected.rendered_encrypted_attachment()?.as_ref() == Some(descriptor),
        "attachment descriptor differs from its authenticated original"
    );
    Ok(())
}
