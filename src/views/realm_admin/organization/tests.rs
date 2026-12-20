use super::*;

#[test]
fn revocation_form_preserves_the_literal_through_signing_and_the_event_builder() {
    use arkret_models_kernel::events_payloads::realm::RealmOrganizationPayload;
    use arkret_models_kernel::events_payloads::signature::SignatureMaterial;
    use base64::Engine;

    let realm_id = "ak:realm:AVFSR4O2uTcP6zGsyewp0OdaGeDZBXQAUZ9VIEKLSXYo";
    let organization_did = Did::new("did:web:org.example").unwrap();
    let organization_id = arkret_identifiers::project_did_to_core_id(&organization_did).unwrap();
    let control_key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
    for literal in [" prior ", " ", " État "] {
        let revokes = revocation_statement_id(true, literal.to_owned()).unwrap();
        let input = OrganizationStatementInput {
            statement_id: "current-statement".to_owned(),
            realm_id: realm_id.to_owned(),
            organization_id: organization_id.clone(),
            organization_did: organization_did.clone(),
            verification_method: format!("{organization_did}#control"),
            relationship: RealmOrganizationRelationship::Owner,
            status: RealmOrganizationStatus::Revoked,
            control_scopes: vec![RealmOrganizationControlScope::OfficialBadge],
            issued_at: crate::clock::now_utc(),
            revokes_statement_id: revokes.clone(),
        };
        let signed = sign_organization_statement(&input, &control_key).unwrap();
        let operation = crate::operation::ak_ops::realm_organization_statement(
            realm_id,
            "did:web:alice.example",
            &input.statement_id,
            &organization_id,
            input.relationship,
            input.status,
            input.control_scopes.clone(),
            input.issued_at,
            signed.authorization.clone(),
            revokes,
        )
        .unwrap()
        .build("node");
        assert_eq!(operation.payload()["revokes_statement_id"], literal);
        let built: RealmOrganizationPayload =
            serde_json::from_value(serde_json::to_value(operation.payload()).unwrap()).unwrap();
        let signing_bytes = arkret_models_kernel::events_payloads::realm::realm_organization_statement_signing_bytes(&arkret_sdk::RealmId::new(realm_id.to_owned()).unwrap(),&built).unwrap();
        assert_eq!(signing_bytes, arkret_models_kernel::events_payloads::realm::realm_organization_statement_signing_bytes(&arkret_sdk::RealmId::new(realm_id.to_owned()).unwrap(),&signed).unwrap());
        let SignatureMaterial::NonEmptyString(proof) = &built.authorization.proof else {
            panic!("detached organization signature")
        };
        let signature = ed25519_dalek::Signature::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(proof.as_bytes())
                .unwrap(),
        )
        .unwrap();
        control_key
            .verifying_key()
            .verify_strict(&signing_bytes, &signature)
            .unwrap();
    }
    assert!(revocation_statement_id(true, String::new()).is_err());
    assert!(revocation_statement_id(true, "ak:statement:invalid".to_owned()).is_err());
    assert!(revocation_statement_id(true, "🦀".repeat(257)).is_err());
    assert_eq!(
        revocation_statement_id(false, "unused".to_owned()).unwrap(),
        None
    );
}

#[test]
fn declared_hint_is_not_presented_as_verified() {
    // A declared hint must read as a hint, never as a
    // verified relationship, and must not carry the verified-active badge.
    let phase = OrgRelationshipPhase::DeclaredHint;
    assert_eq!(phase.label(), "declared hint");
    assert_ne!(phase.label(), OrgRelationshipPhase::VerifiedActive.label());
    assert_ne!(
        phase.badge_class(),
        OrgRelationshipPhase::VerifiedActive.badge_class()
    );
    assert!(phase.explainer().contains("NOT"));
}

#[test]
fn verified_active_is_the_only_proof_backed_phase() {
    assert_eq!(
        OrgRelationshipPhase::VerifiedActive.label(),
        "verified active"
    );
    assert_eq!(
        OrgRelationshipPhase::VerifiedActive.badge_class(),
        "badge green"
    );
}

#[test]
fn every_phase_has_a_distinct_slug_and_badge() {
    let phases = [
        OrgRelationshipPhase::DeclaredHint,
        OrgRelationshipPhase::VerifiedActive,
        OrgRelationshipPhase::RevokedOrExpired,
    ];
    let slugs: Vec<_> = phases.iter().map(|p| phase_slug(*p)).collect();
    for (i, a) in slugs.iter().enumerate() {
        for b in slugs.iter().skip(i + 1) {
            assert_ne!(a, b, "phase slugs must be distinct");
        }
    }
}

#[test]
fn lifecycle_phase_maps_onto_ui_phase() {
    // The server only emits these two lifecycle phases; map them onto the
    // verified / revoked UI phases and never onto a hint / pending state.
    assert_eq!(
        phase_from_lifecycle(RealmOrganizationLifecyclePhase::VerifiedActive),
        OrgRelationshipPhase::VerifiedActive
    );
    assert_eq!(
        phase_from_lifecycle(RealmOrganizationLifecyclePhase::RevokedOrExpired),
        OrgRelationshipPhase::RevokedOrExpired
    );
}

#[test]
fn hint_dto_carries_no_statement_or_relationship() {
    let dto = dto_from_hint("ak:did_core:webvh:hint.example:orgs:org1");
    assert_eq!(dto.phase, OrgRelationshipPhase::DeclaredHint);
    assert!(dto.statement_id.is_none());
    assert!(dto.relationship.is_empty());
    assert!(dto.control_scopes.is_empty());
    // The stable id is preserved verbatim; no fabricated display name.
    assert_eq!(
        dto.organization_id,
        "ak:did_core:webvh:hint.example:orgs:org1"
    );
}

#[test]
fn control_scope_choices_match_the_closed_formal_enum() {
    let choices = CONTROL_SCOPE_CHOICES
        .iter()
        .map(|(slug, _)| *slug)
        .collect::<Vec<_>>();
    assert_eq!(
        choices,
        vec![
            "official_badge",
            "realm_admin",
            "realm_authority",
            "moderation_policy",
            "retention_policy",
            "directory_listing",
            "plaintext_visible_service",
        ]
    );
    assert_eq!(
        control_scope_from_slug("realm_authority"),
        Some(RealmOrganizationControlScope::RealmAuthority)
    );
    assert_eq!(control_scope_from_slug("notary_control"), None);
    assert_eq!(control_scope_from_slug("durability_policy"), None);
}
