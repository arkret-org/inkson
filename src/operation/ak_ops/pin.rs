//! Typed `ak.pin.reorder` builder and fractional-rank helper (`G-24`).

use super::TypedOperationBuilder;

/// Build an `ak.pin.reorder` operation (`PinReorderPayload`) scoped to one
/// `PinScope`.
pub fn pin_reorder(
    realm_id: &str,
    actor: &str,
    pin_scope: arkret_sdk::PinScope,
    target_ref: &str,
    rank: &str,
    expected_rank: Option<&str>,
) -> anyhow::Result<TypedOperationBuilder> {
    let target = target_ref.trim();
    let new_rank = rank.trim();
    anyhow::ensure!(!target.is_empty(), "pin target_ref must not be empty");
    anyhow::ensure!(!new_rank.is_empty(), "pin rank must not be empty");
    let payload = arkret_sdk::PinReorderPayload {
        pin_scope,
        target_ref: target.to_owned(),
        rank: new_rank.to_owned(),
        expected_rank: expected_rank.and_then(|r| {
            let trimmed = r.trim();
            (!trimmed.is_empty()).then_some(trimmed.to_owned())
        }),
    };
    Ok(
        TypedOperationBuilder::new::<arkret_sdk::event_spec::PinReorder>(realm_id, actor, payload)
            .target_ref(target),
    )
}

/// Compute a deterministic lexicographic rank when moving item at `index` up
/// (`delta = -1`) or down (`delta = 1`) within an ordered list of ranks.
pub fn compute_reordered_pin_rank(
    ordered_ranks: &[String],
    index: usize,
    move_up: bool,
) -> Option<String> {
    if ordered_ranks.len() < 2 || index >= ordered_ranks.len() {
        return None;
    }
    let target_index = if move_up {
        index.checked_sub(1)?
    } else {
        let next = index + 1;
        if next >= ordered_ranks.len() {
            return None;
        }
        next
    };
    let anchor = ordered_ranks[target_index].as_str();
    let (left, right) = if move_up {
        (
            target_index
                .checked_sub(1)
                .map(|i| ordered_ranks[i].as_str()),
            Some(anchor),
        )
    } else {
        (
            Some(anchor),
            ordered_ranks.get(target_index + 1).map(String::as_str),
        )
    };
    arkret_sdk::rank_between(left, right).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "ak:realm:AWea2MtI5dOI1LSRyI266_gQVrWUd0po0dxZiJNsH8kN";
    const ACTOR: &str = "ak:did_core:web:alice.example";
    const TARGET: &str = "ak:strand:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1";

    #[test]
    fn moving_one_step_respects_both_neighbours() {
        let ranks = ["a", "a1", "a2", "b"].map(String::from);
        for (index, up, lower) in [(2, true, 0), (0, false, 1)] {
            let rank = compute_reordered_pin_rank(&ranks, index, up).unwrap();
            assert!(ranks[lower] < rank && rank < ranks[lower + 1]);
        }
        let exhausted = ["0", "00", "1"].map(String::from);
        assert_eq!(compute_reordered_pin_rank(&exhausted, 2, true), None);
    }

    #[test]
    fn pin_reorder_builds_closed_event_and_computes_bounds() {
        let ranks = vec!["a".to_owned(), "b".to_owned(), "c".to_owned()];
        assert!(compute_reordered_pin_rank(&ranks, 0, true).is_none());
        assert!(compute_reordered_pin_rank(&ranks, 2, false).is_none());
        let up = compute_reordered_pin_rank(&ranks, 1, true).expect("move up");
        assert!(up < ranks[0]);
        let down = compute_reordered_pin_rank(&ranks, 1, false).expect("move down");
        assert!(down > ranks[2]);

        let op = pin_reorder(
            REALM,
            ACTOR,
            arkret_sdk::PinScope::Realm {
                id: arkret_sdk::RealmId::new(REALM).unwrap(),
            },
            TARGET,
            &up,
            Some("b"),
        )
        .expect("pin reorder")
        .build_sdk_event("inkson")
        .expect("sdk event");
        assert_eq!(op.kind(), "ak.pin.reorder");
    }
}
