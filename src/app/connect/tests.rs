use super::*;

#[tokio::test]
async fn describe_outage_reuses_only_the_exact_accepted_context() {
    let account = crate::test_support::AccountFixture::new("ak:did_core:web:alice.example").build();
    let transport = crate::transport::TransportClient::new(
        account.server_url.as_str(),
        crate::transport::RequestContext::new("unused-no-http"),
    )
    .unwrap();
    let restored = accepted_account_context(
        &transport,
        account.authority.principal_id.clone(),
        None,
        Some(&account),
        account.device_id.as_str(),
        account.server_url.as_str(),
    )
    .await
    .unwrap();
    assert_eq!(restored.authority, account.authority);
    assert_eq!(
        restored.principal_control_realm_id,
        account.principal_control_realm_id
    );
    assert_eq!(restored.resolution, account.resolution);
    assert_eq!(restored.device_id, account.device_id);
    for (principal, device, route, current) in [
        (
            crate::test_support::core_id("ak:did_core:web:bob.example"),
            account.device_id.as_str(),
            account.server_url.as_str(),
            Some(&account),
        ),
        (
            account.authority.principal_id.clone(),
            "ak:device:01964137-0000-7000-8000-0000000000b0",
            account.server_url.as_str(),
            Some(&account),
        ),
        (
            account.authority.principal_id.clone(),
            account.device_id.as_str(),
            "https://other.example",
            Some(&account),
        ),
        (
            account.authority.principal_id.clone(),
            account.device_id.as_str(),
            account.server_url.as_str(),
            None,
        ),
    ] {
        assert!(
            accepted_account_context(&transport, principal, None, current, device, route)
                .await
                .is_err()
        );
    }
}

#[test]
fn stale_bootstrap_lease_cannot_invalidate_replacement_session() {
    // Session cache mutations share the signer/scope tests' process-wide fence.
    let _scope = crate::secure_key_store::DeviceSeedScopeTestGuard::replace(None);
    let coordinator = crate::runtime::session::SessionCoordinator::new(|| {
        Box::pin(async { crate::runtime::session::CurrentSessionRefresh::retry_later("unused") })
    });
    let invalidated = std::rc::Rc::new(std::cell::RefCell::new(false));
    coordinator.set_invalidator({
        let invalidated = invalidated.clone();
        move |_| *invalidated.borrow_mut() = true
    });
    let lease = BootstrapSessionLease::new(coordinator.clone(), coordinator.generation());

    coordinator.replace("new-login-credential");

    assert!(!lease.invalidate("late connect failure"));
    assert!(!*invalidated.borrow());
    assert_eq!(
        coordinator.credential().as_deref(),
        Some("new-login-credential")
    );
}

#[test]
fn authorized_device_requires_exact_directory_signer_match() {
    let device = "ak:device:01964137-0000-7000-8000-000000000001";
    let viewer = serde_json::json!({
        "devices": [{
            "device_id": device,
            "status": "active",
            "verification_state": "verified",
            "verification_source": "genesis",
            "authorized_event_id": "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e"
        }]
    });

    assert_eq!(
        device_authorization_probe_from_account_viewer(&viewer, device, true),
        (false, false)
    );
    assert_eq!(
        device_authorization_probe_from_account_viewer(&viewer, device, false),
        (true, false)
    );
}

#[test]
fn unauthorized_current_device_detects_existing_pairing_provider() {
    let viewer = serde_json::json!({
        "devices": [
            {
                "device_id": "ak:device:new",
                "status": "active",
                "verification_state": "unresolved"
            },
            {
                "device_id": "ak:device:existing",
                "status": "active",
                "verification_state": "verified"
            }
        ]
    });

    assert_eq!(
        device_authorization_probe_from_account_viewer(&viewer, "ak:device:new", false),
        (true, true)
    );
}
