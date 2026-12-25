use arkret_models_kernel::events_payloads::realm::{
    RealmOrganizationAuthorization, RealmOrganizationControlScope, RealmOrganizationIssuerRole,
    RealmOrganizationRelationship, RealmOrganizationStatus,
};
use arkret_models_kernel::events_payloads::signature::SignatureMaterial;

use super::*;

const REALM_ID: &str = "ak:realm:AVFSR4O2uTcP6zGsyewp0OdaGeDZBXQAUZ9VIEKLSXYo";
const ACTOR: &str = "did:web:alice.example";
const ORGANIZATION_ID: &str = "ak:did_core:webvh:example.test";
const ORG_VM: &str = "did:webvh:example.test:orgs:org1#k1";

fn signed_at() -> arkret_canonical::Timestamp {
    arkret_canonical::Timestamp::from_utc_calendar(2026, 6, 25, 12, 0, 0).unwrap()
}

fn organization_id() -> arkret_sdk::DidCoreId {
    arkret_sdk::DidCoreId::new(ORGANIZATION_ID.to_owned()).unwrap()
}

fn direct_org_auth() -> RealmOrganizationAuthorization {
    // Organization is a non-delegated role: no delegation_ref.
    RealmOrganizationAuthorization {
        issuer_id: organization_id(),
        issuer_role: RealmOrganizationIssuerRole::Organization,
        verification_method: arkret_sdk::DidUrl::new(ORG_VM).unwrap(),
        delegation_ref: None,
        executed_by: None,
        signed_at: signed_at(),
        proof: SignatureMaterial::NonEmptyString(arkret_sdk::NonEmptyString::new("c2ln").unwrap()),
    }
}

fn delegated_org_auth() -> RealmOrganizationAuthorization {
    RealmOrganizationAuthorization {
        issuer_id: crate::mls_api_helpers::principal_core_id("did:web:gov.example").unwrap(),
        issuer_role: RealmOrganizationIssuerRole::GovernanceService,
        verification_method: arkret_sdk::DidUrl::new("did:web:gov.example#k1").unwrap(),
        delegation_ref: Some("ak:grant:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH".to_owned()),
        executed_by: None,
        signed_at: signed_at(),
        proof: SignatureMaterial::NonEmptyString(arkret_sdk::NonEmptyString::new("c2ln").unwrap()),
    }
}

#[test]
fn active_statement_matches_registered_payload_schema() {
    let event = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-1",
        &organization_id(),
        RealmOrganizationRelationship::Owner,
        RealmOrganizationStatus::Active,
        vec![
            RealmOrganizationControlScope::OfficialBadge,
            RealmOrganizationControlScope::RealmAdmin,
        ],
        signed_at(),
        direct_org_auth(),
        None,
    )
    .expect("builds")
    .build("node");

    assert_eq!(event.kind().as_str(), "ak.realm.organization");
    // The statement and event target bind the stable organization id.
    assert_eq!(event.local_target_ref(), Some(ORGANIZATION_ID));
    assert_eq!(
        event.payload()["organization_id"],
        "ak:did_core:webvh:example.test"
    );
    assert_eq!(event.payload()["relationship"], "owner");
    assert_eq!(event.payload()["status"], "active");
    assert!(!event.payload().contains_key("revokes_statement_handle"));
    // The organization proof is carried verbatim, not synthesized from the
    // local login session.
    assert_eq!(
        event.payload()["authorization"]["issuer_role"],
        "organization"
    );
    assert_eq!(event.payload()["authorization"]["proof"], "c2ln");
    assert_payload_field_names_are_spec_canonical(event.payload());
    assert_registered_payload_valid(&event);
}

#[test]
fn delegated_active_statement_carries_delegation_ref() {
    let event = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-gov",
        &organization_id(),
        RealmOrganizationRelationship::Governance,
        RealmOrganizationStatus::Active,
        vec![RealmOrganizationControlScope::ModerationPolicy],
        signed_at(),
        delegated_org_auth(),
        None,
    )
    .expect("builds")
    .build("node");

    assert_eq!(event.payload()["relationship"], "governance");
    assert_eq!(
        event.payload()["authorization"]["issuer_role"],
        "governance_service"
    );
    assert_eq!(
        event.payload()["authorization"]["delegation_ref"],
        "ak:grant:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH"
    );
    assert_registered_payload_valid(&event);
}

#[test]
fn revoked_statement_matches_registered_payload_schema() {
    let event = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-2",
        &organization_id(),
        RealmOrganizationRelationship::Owner,
        RealmOrganizationStatus::Revoked,
        vec![RealmOrganizationControlScope::OfficialBadge],
        signed_at(),
        direct_org_auth(),
        Some("org-stmt-1".to_owned()),
    )
    .expect("builds")
    .build("node");

    assert_eq!(event.payload()["status"], "revoked");
    assert_eq!(event.payload()["revokes_statement_handle"], "org-stmt-1");
    assert_registered_payload_valid(&event);
}

#[test]
fn revoked_without_revokes_statement_handle_is_rejected() {
    let error = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-3",
        &organization_id(),
        RealmOrganizationRelationship::Owner,
        RealmOrganizationStatus::Revoked,
        vec![RealmOrganizationControlScope::OfficialBadge],
        signed_at(),
        direct_org_auth(),
        None,
    )
    .expect_err("revoked must require revokes_statement_handle");
    assert!(
        error.to_string().contains("revokes_statement_handle"),
        "{error:#}"
    );
}

#[test]
fn active_with_revokes_statement_handle_is_rejected() {
    let error = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-4",
        &organization_id(),
        RealmOrganizationRelationship::Owner,
        RealmOrganizationStatus::Active,
        vec![RealmOrganizationControlScope::OfficialBadge],
        signed_at(),
        direct_org_auth(),
        Some("org-stmt-1".to_owned()),
    )
    .expect_err("active must not carry revokes_statement_handle");
    assert!(
        error.to_string().contains("revokes_statement_handle"),
        "{error:#}"
    );
}

#[test]
fn delegated_role_without_delegation_ref_is_rejected() {
    let mut auth = delegated_org_auth();
    auth.delegation_ref = None;
    let error = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-5",
        &organization_id(),
        RealmOrganizationRelationship::Governance,
        RealmOrganizationStatus::Active,
        vec![RealmOrganizationControlScope::ModerationPolicy],
        signed_at(),
        auth,
        None,
    )
    .expect_err("delegated role must carry delegation_ref");
    assert!(error.to_string().contains("delegation_ref"), "{error:#}");
}

#[test]
fn non_delegated_role_with_delegation_ref_is_rejected() {
    let mut auth = direct_org_auth();
    auth.delegation_ref = Some("ak:grant:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH".to_owned());
    let error = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-6",
        &organization_id(),
        RealmOrganizationRelationship::Owner,
        RealmOrganizationStatus::Active,
        vec![RealmOrganizationControlScope::OfficialBadge],
        signed_at(),
        auth,
        None,
    )
    .expect_err("non-delegated role must not carry delegation_ref");
    assert!(error.to_string().contains("delegation_ref"), "{error:#}");
}

#[test]
fn missing_proof_is_rejected_by_registered_schema() {
    assert!(
        arkret_sdk::NonEmptyString::new(String::new()).is_err(),
        "the strong type boundary must reject an empty proof"
    );
}

#[test]
fn empty_control_scopes_is_rejected() {
    let error = ak_ops::realm_organization_statement(
        REALM_ID,
        ACTOR,
        "org-stmt-8",
        &organization_id(),
        RealmOrganizationRelationship::Owner,
        RealmOrganizationStatus::Active,
        Vec::new(),
        signed_at(),
        direct_org_auth(),
        None,
    )
    .expect_err("control_scopes must not be empty");
    assert!(error.to_string().contains("control_scopes"), "{error:#}");
}
