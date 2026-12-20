//! Generic Relation create / tombstone builders.

use super::TypedOperationBuilder;

fn relation_definition(
    kind: &str,
    from_ref: arkret_sdk::RelationEndpoint,
    to_ref: arkret_sdk::RelationEndpoint,
) -> anyhow::Result<arkret_sdk::RelationDefinition> {
    let definition = arkret_sdk::RelationDefinition {
        relation_kind: arkret_sdk::RelationKind::from_wire(kind),
        from_ref,
        to_ref,
        rank: None,
        fields: Default::default(),
        encrypted_fields: None,
    };
    definition.validate()?;
    Ok(definition)
}

fn relation_domain(
    domain_kind: arkret_sdk::RelationPrimaryConflictDomainKind,
    definition: &arkret_sdk::RelationDefinition,
) -> anyhow::Result<arkret_sdk::RelationPrimaryConflictDomain> {
    arkret_sdk::RelationPrimaryConflictDomain::try_new(
        domain_kind,
        definition.relation_kind.clone(),
        definition.from_ref.clone(),
        matches!(
            domain_kind,
            arkret_sdk::RelationPrimaryConflictDomainKind::Tuple
        )
        .then(|| definition.to_ref.clone()),
    )
    .map_err(anyhow::Error::from)
}

pub(crate) fn relation_actor_domain(
    kind: &str,
    from_ref: &str,
    target_actor: &arkret_sdk::ActorId,
) -> anyhow::Result<arkret_sdk::RelationPrimaryConflictDomain> {
    let definition = relation_definition(kind, from_ref.into(), target_actor.clone().into())?;
    relation_domain(
        arkret_sdk::RelationPrimaryConflictDomainKind::Tuple,
        &definition,
    )
}

/// Build an `ak.relation.create` payload only from a Station-verified exact
/// current result. `None` is therefore reachable only through the formal
/// Relation `never_written` outcome, never through a local default.
pub(crate) fn relation_create_payload(
    kind: &str,
    from_ref: arkret_sdk::RelationEndpoint,
    to_ref: arkret_sdk::RelationEndpoint,
    domain_kind: arkret_sdk::RelationPrimaryConflictDomainKind,
    current: &crate::event_submit::VerifiedRelationCurrent,
) -> anyhow::Result<arkret_sdk::RelationCreatePayload> {
    let definition = relation_definition(kind, from_ref, to_ref)?;
    let domain = relation_domain(domain_kind, &definition)?;
    arkret_sdk::RelationCreatePayload::try_new(
        domain.clone(),
        current.expected_commit_id_for_create(&domain)?,
        definition,
    )
    .map_err(anyhow::Error::from)
}

/// Build a schema-legal `ak.relation.create` event whose `to_ref` is an actor.
pub(crate) fn relation_create_for_actor(
    realm_id: &str,
    actor: &str,
    kind: &str,
    from_ref: &str,
    target_actor: &arkret_sdk::ActorId,
    current: &crate::event_submit::VerifiedRelationCurrent,
) -> anyhow::Result<TypedOperationBuilder> {
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RelationCreate,
    >(
        realm_id,
        actor,
        relation_create_payload(
            kind,
            from_ref.into(),
            target_actor.clone().into(),
            arkret_sdk::RelationPrimaryConflictDomainKind::Tuple,
            current,
        )?,
    ))
}

/// Build an `ak.relation.tombstone` from the exact present Relation returned
/// for the assignment tuple. The local projection's RelationId is never used
/// as authority.
pub(crate) fn relation_tombstone_for_actor(
    realm_id: &str,
    actor: &str,
    kind: &str,
    from_ref: &str,
    target_actor: &arkret_sdk::ActorId,
    current: &crate::event_submit::VerifiedRelationCurrent,
) -> anyhow::Result<TypedOperationBuilder> {
    let domain = relation_actor_domain(kind, from_ref, target_actor)?;
    let (revision, relation) = current.present(&domain)?;
    let relation_id = relation.id.clone().ok_or_else(|| {
        anyhow::anyhow!("exact present Relation current result lacks its materialized id")
    })?;
    let payload = arkret_sdk::RelationTombstonePayload {
        primary_conflict_domain: domain,
        expected_commit_id: revision.commit_id.clone(),
        relation_id: relation_id.clone(),
        reason: None,
        encrypted_reason: None,
    };
    payload.validate()?;
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::RelationTombstone>(
            realm_id, actor, payload,
        )
        .target_ref(relation_id.as_str()),
    )
}

/// Reassign a tuple in one commit, with both exact Current revisions.
pub(crate) fn replace_assignee(
    realm_id: &str,
    actor: &str,
    strand: &str,
    old: (
        &arkret_sdk::ActorId,
        &crate::event_submit::VerifiedRelationCurrent,
    ),
    new: (
        &arkret_sdk::ActorId,
        &crate::event_submit::VerifiedRelationCurrent,
    ),
) -> anyhow::Result<TypedOperationBuilder> {
    let old_domain = relation_actor_domain("assigned_to", strand, old.0)?;
    let (revision, relation) = old.1.present(&old_domain)?;
    let old_id = relation
        .id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("exact assignment lacks its materialized id"))?;
    let new_domain = relation_actor_domain("assigned_to", strand, new.0)?;
    let payload = arkret_models_collaboration::events_payloads::relation::RelationReplacePayload {
        old_primary_conflict_domain: old_domain,
        old_expected_commit_id: revision.commit_id.clone(),
        old_relation_id: old_id,
        new_expected_commit_id: new.1.expected_commit_id_for_create(&new_domain)?,
        new_primary_conflict_domain: new_domain,
        relation: relation_definition("assigned_to", strand.into(), new.0.clone().into())?,
        reason: None,
        encrypted_reason: None,
    };
    payload.validate()?;
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RelationReplace,
    >(realm_id, actor, payload))
}

/// First-class object-to-object collaboration relations exposed in Strand /
/// Kanban card detail (`G-22`).
pub const COLLABORATION_RELATION_KINDS: &[&str] =
    &["depends_on", "blocks", "references", "derived_from"];

/// Compute the tuple conflict domain for an object-to-object relation
/// (`depends_on`, `blocks`, `references`, `derived_from`, `belongs_to`).
pub(crate) fn relation_object_domain(
    kind: &str,
    from_ref: &str,
    to_ref: &str,
) -> anyhow::Result<arkret_sdk::RelationPrimaryConflictDomain> {
    let from = from_ref.trim();
    let to = to_ref.trim();
    anyhow::ensure!(
        !from.is_empty() && !to.is_empty(),
        "Relation endpoints must be non-empty"
    );
    anyhow::ensure!(from != to, "Relation cannot target itself");
    let definition = relation_definition(kind, from.into(), to.into())?;
    let domain_kind = if kind == "belongs_to" {
        arkret_sdk::RelationPrimaryConflictDomainKind::From
    } else {
        arkret_sdk::RelationPrimaryConflictDomainKind::Tuple
    };
    relation_domain(domain_kind, &definition)
}

/// Build an `ak.relation.create` for a first-class object-to-object business
/// relation (`depends_on` / `blocks` / `references` / `derived_from`).
pub(crate) fn relation_create_for_object(
    realm_id: &str,
    actor: &str,
    kind: &str,
    from_ref: &str,
    to_ref: &str,
    current: &crate::event_submit::VerifiedRelationCurrent,
) -> anyhow::Result<TypedOperationBuilder> {
    anyhow::ensure!(
        COLLABORATION_RELATION_KINDS.contains(&kind),
        "unsupported collaboration relation kind: {kind}"
    );
    let from = from_ref.trim();
    let to = to_ref.trim();
    anyhow::ensure!(from != to, "Relation cannot target itself");
    Ok(TypedOperationBuilder::new::<
        arkret_sdk::event_spec::RelationCreate,
    >(
        realm_id,
        actor,
        relation_create_payload(
            kind,
            from.into(),
            to.into(),
            arkret_sdk::RelationPrimaryConflictDomainKind::Tuple,
            current,
        )?,
    ))
}

/// Build an `ak.relation.tombstone` for an object-to-object relation, including
/// `belongs_to` (`1042` — detach a Strand from one board without deleting the
/// Strand or affecting other boards/discussions).
pub(crate) fn relation_tombstone_for_object(
    realm_id: &str,
    actor: &str,
    kind: &str,
    from_ref: &str,
    to_ref: &str,
    current: &crate::event_submit::VerifiedRelationCurrent,
) -> anyhow::Result<TypedOperationBuilder> {
    let domain = relation_object_domain(kind, from_ref, to_ref)?;
    let (revision, relation) = current.present(&domain)?;
    let relation_id = relation.id.clone().ok_or_else(|| {
        anyhow::anyhow!("exact present Relation current result lacks its materialized id")
    })?;
    let payload = arkret_sdk::RelationTombstonePayload {
        primary_conflict_domain: domain,
        expected_commit_id: revision.commit_id.clone(),
        relation_id: relation_id.clone(),
        reason: None,
        encrypted_reason: None,
    };
    payload.validate()?;
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::RelationTombstone>(
            realm_id, actor, payload,
        )
        .target_ref(relation_id.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const STRAND_A: &str = "ak:strand:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1";
    const STRAND_B: &str = "ak:strand:AV624IkuHj3HmxAYE6uyYmBa4Est3gGGdnOsjn71z5L2";
    const BOARD_A: &str = "ak:space:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19";

    #[test]
    fn object_relation_domain_rejects_self_links_and_supports_board_detach() {
        assert!(relation_object_domain("depends_on", STRAND_A, STRAND_A).is_err());
        assert!(relation_object_domain("depends_on", STRAND_A, STRAND_B).is_ok());
        assert!(relation_object_domain("blocks", STRAND_A, STRAND_B).is_ok());
        assert!(relation_object_domain("references", STRAND_A, STRAND_B).is_ok());
        assert!(relation_object_domain("derived_from", STRAND_A, STRAND_B).is_ok());
        assert!(relation_object_domain("belongs_to", STRAND_A, BOARD_A).is_ok());
    }
}
