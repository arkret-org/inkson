//! Send a single canonical MLS block through the ordinary durable message path.
pub(crate) async fn send_ordinary_mls_block(
    api: &crate::transport::TransportClient,
    store: crate::runtime::input::StateStoreHandle,
    realm: &arkret_sdk::RealmId,
    strand: &arkret_sdk::StrandId,
    authority: &arkret_sdk::AccountId,
    device: &arkret_sdk::DeviceId,
    block: arkret_sdk::ContentBlock,
) -> anyhow::Result<crate::models::EventSubmissionProgress> {
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    let plain = arkret_sdk::canonical::canonical_json_bytes(&block)?;
    let created_at = crate::clock::now_utc_millis();
    let message = crate::views::chat::model::chat_message_authoring_intent(
        strand.as_str(),
        arkret_sdk::MessageAuthoringContent::Plaintext {
            content: block,
            metadata: None,
        },
        None,
    )?;
    let frozen = api
        .event_submitter()?
        .with_authority(authority.clone())
        .with_state_store(store.clone())
        .prepare_message_encryption_intent(scope.clone(), &message, created_at)
        .await?;
    let material = crate::mls::content_roots::prepare_material(
        api,
        &store,
        &frozen,
        "/payload/encrypted_content",
        arkret_sdk::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        &plain,
    )
    .await?;
    let (encrypted, barrier) = store.write(|state| -> anyhow::Result<_> {
        let checkpoint = state.mls_checkpoint_for_scope(&scope).ok_or_else(|| {
            anyhow::anyhow!("ordinary message lacks its accepted private checkpoint")
        })?;
        let reference = state
            .mls_group_state_ref_for_scope(&scope, &checkpoint.group_id, checkpoint.epoch)
            .map_err(anyhow::Error::msg)?;
        let encrypted = crate::mls::runtime::encrypt_message_with_device_snapshot(
            state,
            secure.as_ref(),
            realm.as_str(),
            authority,
            device,
            "application/vnd.arkret.message+json",
            arkret_sdk::EventKind::MessageCreate.as_str(),
            reference,
            &plain,
            None,
            None,
            None,
            None,
            material,
            None,
        )
        .map_err(|error| anyhow::anyhow!("ordinary native MLS encryption: {error:?}"))?;
        Ok((encrypted.content, state.begin_durable_flush()?))
    })?;
    barrier.wait().await?;
    let write = store
        .read(|state| state.capture_e2ee_plaintext_cache_secure_write())?
        .ok_or_else(|| anyhow::anyhow!("active private cache namespace unavailable"))?;
    crate::LocalStateStore::persist_captured_e2ee_cache_write_durable(secure.as_ref(), write)
        .await?;
    let encryption_context = arkret_sdk::MessageEncryptionContext {
        scheme: encrypted.pre_encryption_header.scheme.clone(),
        effective_scope: encrypted.pre_encryption_header.effective_scope.clone(),
        sender_domain: encrypted.pre_encryption_header.sender_domain.clone(),
        producer: encrypted
            .pre_encryption_header
            .material
            .content_context
            .producer
            .clone(),
        outer_event_digest: arkret_sdk::Hash::new(arkret_sdk::canonical::canonical_sha256(
            &encrypted.pre_encryption_header.material.outer_event,
        )?)?,
    };
    // The ordinary product author takes the real host store explicitly.
    let send = crate::views::chat::model::send_ordinary_chat_message_with_blob_refs(
        api,
        store,
        realm.as_str(),
        scope,
        strand.as_str(),
        arkret_sdk::MessageAuthoringContent::Mls {
            encrypted_content: arkret_sdk::mls::encrypted_envelope_from_payload(&encrypted)?,
            encrypted_metadata: None,
            encryption_context,
        },
        None,
        format!("native-message:{}", crate::operation::uuid_v7()),
        Vec::new(),
        None,
        created_at,
    );
    send.await.map_err(anyhow::Error::msg)
}
