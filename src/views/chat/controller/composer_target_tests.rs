use super::*;

#[test]
fn watch_refresh_coalesces_live_changes_without_retiring_the_write() {
    let mut queue = WatchRefreshQueue::<u8>::default();
    assert!(queue.enqueue(Some((1, 7))));
    let before_write = queue.publication;
    let ticket = queue.begin_write(&7).unwrap();
    for sequence in 2..20 {
        assert!(!queue.enqueue(Some((sequence, 7))));
    }
    assert!(!queue.may_publish(1, before_write, &7));
    assert!(!queue.may_publish(19, queue.publication, &7));
    // A background read's cleanup owns only `running`, never this ticket.
    assert!(
        queue.finish_read(),
        "read completion keeps the active write pending"
    );
    assert!(queue.write.is_some());
    assert!(queue.finish_write(ticket, &7));
    assert!(queue.write.is_none());
    assert!(!queue.may_publish(19, before_write, &7));
    assert!(queue.enqueue(Some((20, 7))));
    assert!(queue.may_publish(20, queue.publication, &7));
}

#[test]
fn watch_replaced_target_does_not_publish_or_settle_another_write() {
    let mut queue = WatchRefreshQueue::<u8>::default();
    assert!(queue.enqueue(Some((1, 7))));
    let old_read = queue.publication;
    let old_write = queue.begin_write(&7).unwrap();
    assert!(!queue.enqueue(Some((2, 8))));
    let new_write = queue.begin_write(&8).unwrap();
    assert!(!queue.finish_write(old_write, &7));
    assert_eq!(queue.write, Some((new_write, 8)));
    assert!(!queue.may_publish(1, old_read, &7));
    assert!(queue.finish_write(new_write, &8));
    assert!(!queue.enqueue(None));
    assert!(queue.latest.is_none());
    assert!(queue.write.is_none());
    assert!(!queue.may_publish(2, queue.publication, &8));
}

#[test]
fn watch_queued_retry_survives_background_reads_without_unlocking_a_write() {
    let mut queue = WatchRefreshQueue::<u8>::default();
    assert!(queue.enqueue(Some((1, 7))));
    assert!(queue.may_retain_presentation(Some(&7), false, true));
    assert!(
        !queue.pending(false, true),
        "a queued read is not a new write"
    );
    assert!(!queue.enqueue(Some((2, 7))));
    assert!(queue.may_retain_presentation(Some(&7), false, true));
    assert!(!queue.pending(false, true));
    let ticket = queue.begin_write(&7).unwrap();
    assert!(
        queue.pending(false, true),
        "only explicit recovery owns the write pending flag"
    );
    assert!(queue.finish_read());
    assert!(queue.pending(false, true));
    assert!(queue.finish_write(ticket, &7));
    assert!(!queue.pending(false, true));
    assert!(!queue.may_retain_presentation(Some(&8), false, true));
    assert!(!queue.may_retain_presentation(None, false, true));
    assert!(
        !queue.may_retain_presentation(Some(&7), false, false),
        "invalid/failed observations are not retained"
    );
}

#[test]
fn watch_read_failure_remains_relevant_across_benign_refresh_but_not_write_or_target_change() {
    let mut queue = WatchRefreshQueue::<u8>::default();
    assert!(queue.enqueue(Some((1, 7))));
    let publication = queue.publication;
    assert!(!queue.enqueue(Some((2, 7))));
    assert!(!queue.may_publish(1, publication, &7));
    assert!(
        queue.read_owns_target(publication, &7),
        "a real failure still invalidates the same cell"
    );
    let ticket = queue.begin_write(&7).unwrap();
    assert!(!queue.read_owns_target(publication, &7));
    assert!(queue.finish_write(ticket, &7));
    assert!(!queue.read_owns_target(publication, &7));
    let publication = queue.publication;
    assert!(!queue.enqueue(Some((3, 8))));
    assert!(!queue.read_owns_target(publication, &7));
}

#[test]
fn watch_target_is_fenced_by_complete_account_device_signer_and_credential() {
    let account = crate::test_support::authority("did:web:alice.example");
    let device =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-0000000000a1").unwrap();
    let replacement_device =
        arkret_sdk::DeviceId::new("ak:device:01964137-0000-7000-8000-0000000000a2").unwrap();
    let _scope =
        crate::secure_key_store::DeviceSeedScopeTestGuard::replace(Some((&account, &device)));
    let signer = std::sync::Arc::new(crate::event_signer::build_ed25519_device_signer(
        [21; 32],
        "did:web:alice.example",
        device.as_str(),
    ));
    let _signer = crate::event_signer::ActiveSignerTestGuard::replace(Some(signer.clone()));
    let request = crate::watch_observation::StrandWatchTarget {
        realm_id: arkret_sdk::RealmId::new("ak:realm:ATwcYH9whQqNBoigPl_CUBVI-Uq5clybecpwS8awgc1Q")
            .unwrap(),
        strand_id: arkret_sdk::StrandId::new(
            "ak:strand:AWXzIPVUImfYgHnXgbHa3_vgjelzSn9R639KPlpGif5c",
        )
        .unwrap(),
        watcher_actor_id: arkret_sdk::ActorId::account(account.clone()),
    };
    let capture = || {
        WatchRefreshTarget::capture(
            "https://station.example".into(),
            "credential-one".into(),
            request.clone(),
        )
        .unwrap()
    };
    let target = capture();
    assert!(target == capture());
    let mut changed_credential = target.clone();
    changed_credential.credential = "credential-two".into();
    assert!(target != changed_credential);
    let mut changed_base = target.clone();
    changed_base.base_url = "https://other.example".into();
    assert!(target != changed_base);
    // Same DID at a different Station is a different complete Account.
    let other_account =
        crate::test_support::authority_at_station("did:web:alice.example", "did:web:other.example");
    crate::secure_key_store::set_active_device_seed_scope(Some((&other_account, &device)));
    assert!(target.session.check_session_identity().is_err());
    assert!(
        WatchRefreshTarget::capture(
            target.base_url.clone(),
            target.credential.clone(),
            request.clone()
        )
        .is_none()
    );
    crate::secure_key_store::set_active_device_seed_scope(Some((&account, &replacement_device)));
    assert!(
        WatchRefreshTarget::capture(
            target.base_url.clone(),
            target.credential.clone(),
            request.clone()
        )
        .is_none(),
        "a selected Device and its active signer must be mutually bound"
    );
    crate::event_signer::replace_active_signer(Some(std::sync::Arc::new(
        crate::event_signer::build_ed25519_device_signer(
            [23; 32],
            "did:web:alice.example",
            replacement_device.as_str(),
        ),
    )));
    assert!(target != capture());
    assert!(target.session.check_session_identity().is_err());
    crate::secure_key_store::set_active_device_seed_scope(Some((&account, &device)));
    crate::event_signer::replace_active_signer(Some(std::sync::Arc::new(
        crate::event_signer::build_ed25519_device_signer(
            [22; 32],
            "did:web:alice.example",
            device.as_str(),
        ),
    )));
    assert!(target != capture());
    assert!(target.session.check_session_identity().is_err());
}

#[test]
fn watch_read_retries_are_bounded_and_observe_server_delay() {
    let temporary = anyhow::Error::new(arkret_sdk::http_client::Error::Api {
        status: 503,
        error: Box::new(
            arkret_sdk::Problem::from_code("revision_unavailable", "fixture")
                .with_retry_after_ms(Some(5_000)),
        ),
        retry_after: None,
    });
    let mut backoff = garth::RetrySchedule::new(
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(4),
    );
    assert_eq!(
        watch_read_retry_delay(&temporary, 1, &mut backoff),
        Some(std::time::Duration::from_secs(5))
    );
    assert!(watch_read_retry_delay(&temporary, 3, &mut backoff).is_none());
    let denied = anyhow::Error::new(arkret_sdk::http_client::Error::Api {
        status: 403,
        error: Box::new(arkret_sdk::Problem::from_code("not_found", "fixture")),
        retry_after: None,
    });
    assert!(watch_read_retry_delay(&denied, 1, &mut backoff).is_none());
    assert!(watch_read_retry_delay(&anyhow::anyhow!("invalid proof"), 1, &mut backoff).is_none());
}

fn target(strand: &str) -> ComposerTarget {
    ComposerTarget {
        authority: crate::test_support::authority("ak:did_core:web:alice.example"),
        device_id: arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-0000000000f1")
            .unwrap(),
        realm_id: "realm".into(),
        strand_id: strand.into(),
    }
}
#[test]
fn hosted_history_activation_preserves_current_draft_and_structured_binding() {
    let app = glory::ui::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = super::controller_context_tests::context(app.scope(), dir.path());
    let original = composer_state(&context, target("a")).unwrap();
    let candidate = crate::messaging::mentions::MentionCandidate {
        subject_account_id: crate::test_support::authority("ak:did_core:web:agent.example"),
        display_name: "aa".into(),
        insert_label: "me/aa".into(),
        subtitle: String::new(),
        is_agent: true,
        is_owned_agent: true,
        controller_subject_account_id: Some(target("a").authority),
        controller_handle_at_time: String::new(),
        agent_slug_at_time: String::new(),
    };
    let draft = original
        .mention_picker_state
        .revise(|picker| picker.select(candidate, "@", Some((0, 1))));
    original.draft.revise(|value| *value = draft);
    original
        .reply_to_message
        .revise(|value| *value = Some("source-reply".into()));
    for _ in 0..3 {
        let child = app.scope().child().unwrap();
        child.dispose();
        let current = composer_state(&context, target("a")).unwrap();
        current
            .draft
            .revise(|value| *value = "retained identity probe".to_owned());
        assert_eq!(original.draft.get_untracked(), "retained identity probe");
        original.draft.revise(|value| *value = "@me/aa ".to_owned());
        assert_eq!(current.draft.get_untracked(), "@me/aa ");
        assert_eq!(
            current
                .mention_picker_state
                .get_untracked()
                .bound_candidates(&current.draft.get_untracked())
                .len(),
            1
        );
        assert_eq!(
            current.reply_to_message.get_untracked().as_deref(),
            Some("source-reply")
        );
    }
}
#[test]
fn composer_switch_keeps_draft_reply_edit_and_late_results_on_original_chat() {
    let app = glory::ui::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = super::controller_context_tests::context(app.scope(), dir.path());
    let a = composer_state(&context, target("a")).unwrap();
    a.draft.revise(|value| *value = "draft a".into());
    a.reply_to_message
        .revise(|value| *value = Some("message a".into()));
    a.edit_draft.revise(|value| *value = "edited a".into());
    let b = composer_state(&context, target("b")).unwrap();
    assert!(b.draft.get_untracked().is_empty());
    b.draft.revise(|value| *value = "draft b".into());
    a.draft
        .revise(|value| *value = "restored a with attachment".into());
    a.compose_upload_status
        .revise(|value| *value = "Upload complete".into());
    assert_eq!(b.draft.get_untracked(), "draft b");
    assert!(b.compose_upload_status.get_untracked().is_empty());
    let restored = composer_state(&context, target("a")).unwrap();
    assert_eq!(restored.draft.get_untracked(), "restored a with attachment");
    assert_eq!(
        restored.reply_to_message.get_untracked().as_deref(),
        Some("message a")
    );
    assert_eq!(restored.edit_draft.get_untracked(), "edited a");
    let mut isolated = vec![target("a"); 3];
    isolated[0].authority = crate::test_support::authority("ak:did_core:web:bob.example");
    isolated[1].device_id =
        arkret_sdk::DeviceId::new("ak:device:0196419b-0000-7000-8000-0000000000f2").unwrap();
    isolated[2].realm_id = "other realm".into();
    for target in isolated {
        assert!(
            composer_state(&context, target)
                .unwrap()
                .draft
                .get_untracked()
                .is_empty()
        );
    }
    context.chat_state.retire_session();
    assert_eq!(
        composer_state(&context, target("a"))
            .unwrap()
            .draft
            .get_untracked(),
        "restored a with attachment"
    );
}

#[test]
fn attachment_rejection_applies_only_to_the_pending_scope_and_session() {
    let app = glory::ui::App::memory();
    let dir = tempfile::tempdir().unwrap();
    let context = super::controller_context_tests::context(app.scope(), dir.path());
    let composer = composer_state(&context, target("a")).unwrap();
    let scope = |byte| arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::from_event_id(&arkret_sdk::EventId::from_digest(
            arkret_sdk::DigestSuite::Sha256,
            [byte; 32],
        )),
    };
    let generation = composer.session_generation;
    let mut draft = crate::attachments::DraftAttachment {
        id: "retained".into(),
        scope: scope(1),
        content: arkret_sdk::ContentBlock::new(arkret_sdk::ContentBlockKind::File, "note.txt"),
        pending: true,
        rejected_in_session: None,
    };
    assert!(!draft.needs_manual_retry("retained", &scope(1), generation));
    let response = |status, code| {
        anyhow::Error::new(arkret_sdk::http_client::Error::Api {
            status,
            error: Box::new(arkret_sdk::Problem::from_code(code, "fixture")),
            retry_after: None,
        })
    };
    for retryable in [
        anyhow::Error::new(arkret_sdk::http_client::Error::Http("lost response".into())),
        response(503, "temporarily_unavailable"),
        response(503, "blob_quota_exceeded"),
    ] {
        draft.record_upload_failure(&response(403, "blob_quota_exceeded"), generation);
        assert!(draft.needs_manual_retry("retained", &scope(1), generation));
        draft.record_upload_failure(&retryable, generation);
        assert!(!draft.needs_manual_retry("retained", &scope(1), generation));
    }
    draft.record_upload_failure(&response(403, "blob_quota_exceeded"), generation);
    assert!(draft.needs_manual_retry("retained", &scope(1), generation));
    assert!(!draft.needs_manual_retry("retained", &scope(2), generation));
    assert!(!draft.needs_manual_retry("other", &scope(1), generation));
    draft.pending = false;
    assert!(!draft.needs_manual_retry("retained", &scope(1), generation));
    draft.pending = true;
    composer.attachments.revise(|drafts| drafts.push(draft));
    composer
        .compose_upload_failed
        .revise(|failed| *failed = true);
    composer
        .compose_upload_status
        .revise(|status| *status = "rejected".into());
    composer
        .attachment_target_key
        .revise(|key| *key = "seen".into());
    let same = composer_state(&context, target("a")).unwrap();
    assert_eq!(same.attachment_target_key.get_untracked(), "seen");
    context.chat_state.retire_session();
    context.session_generation.revise(|value| *value += 1);
    let next = composer_state(&context, target("a")).unwrap();
    assert!(next.attachment_target_key.get_untracked().is_empty());
    assert!(!next.compose_upload_failed.get_untracked());
    assert!(next.compose_upload_status.get_untracked().is_empty());
    let retained = next.attachments.get_untracked();
    assert!(retained[0].pending);
    assert!(!retained[0].needs_manual_retry("retained", &scope(1), next.session_generation));
}

#[test]
fn watch_reads_follow_the_cell_instead_of_every_publication() {
    let mut queue = WatchRefreshQueue::<u8>::default();
    assert!(queue.needs_read(Some(&7), None, false));
    assert!(queue.enqueue(Some((1, 7))));
    assert!(!queue.needs_read(Some(&7), None, false));
    assert!(queue.needs_read(Some(&7), Some(None), false));
    queue.finish_read();
    for _ in 0..20 {
        assert!(!queue.needs_read(Some(&7), None, true));
        assert!(!queue.needs_read(Some(&7), Some(None), true));
    }
    assert!(queue.needs_read(Some(&7), Some(None), false));
    let updated = arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::StrandWatch {
            strand_id: arkret_sdk::StrandId::new(
                "ak:strand:AWXzIPVUImfYgHnXgbHa3_vgjelzSn9R639KPlpGif5c",
            )
            .unwrap(),
            watcher_actor_id: arkret_sdk::ActorId::account(crate::test_support::authority(
                "did:web:alice.example",
            )),
        },
        revision: arkret_sdk::CurrentRevision {
            stream_position: 5,
            commit_id: arkret_sdk::StreamCommitId::from_digest([7; 32]),
        },
        value: serde_json::json!({}),
    };
    assert!(queue.needs_read(Some(&7), Some(Some(updated.clone())), true));
    assert!(!queue.needs_read(Some(&7), Some(Some(updated)), true));
    assert!(queue.needs_read(Some(&7), Some(None), true));
    assert!(queue.needs_read(Some(&8), Some(None), true));
    assert!(queue.needs_read(None, None, true));
}
