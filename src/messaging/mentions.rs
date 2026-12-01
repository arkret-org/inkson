//! G3.Y2 — @mention picker state.
//!
//! The chat composer hosts an @mention picker that surfaces the current
//! Space's participants as the user types `@`. We keep the picker state
//! in a small struct so the chat view can render `mention-picker` /
//! `mention-suggestion` / `mention-chip` testids off of a single
//! signal instead of juggling three.

use serde::{Deserialize, Serialize};

/// One row in the mention picker dropdown.
///
/// The subject is carried as the complete `AccountId` the roster resolved, so
/// a chip can never be turned into a mention node that is missing its Station
/// component (`identity-handles.md §3.8`). A participant this client cannot
/// resolve to a whole account produces no candidate at all.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MentionCandidate {
    pub subject_account_id: arkret_sdk::AccountId,
    pub display_name: String,
    #[serde(default)]
    pub insert_label: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub is_agent: bool,
    /// Selection-time intent stays local and survives missing current roster
    /// material, so a private draft cannot silently become a shared message.
    #[serde(skip)]
    pub is_owned_agent: bool,
    /// Complete controller account for an agent candidate; `None` for a
    /// non-agent row and for an agent whose controller account is not yet
    /// resolved.
    #[serde(default)]
    pub controller_subject_account_id: Option<arkret_sdk::AccountId>,
    #[serde(default)]
    pub controller_handle_at_time: String,
    #[serde(default)]
    pub agent_slug_at_time: String,
}

impl MentionCandidate {
    pub fn insert_label(&self) -> &str {
        if self.insert_label.trim().is_empty() {
            &self.display_name
        } else {
            &self.insert_label
        }
    }
}

/// Composer-side state for the @mention picker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MentionPickerState {
    /// `true` when the picker dropdown is open.
    pub open: bool,
    /// Active filter, derived from the text after the most recent `@`.
    pub query: String,
    /// Byte range in the draft for the active `@...` token. The picker
    /// replaces this exact range so choosing a member after typing `@bo`
    /// updates the text at the cursor position instead of appending.
    pub active_range: Option<(usize, usize)>,
    /// Subject IDs already inserted into the current draft. The picker uses
    /// this to render `mention-chip` rows above the textarea and to
    /// avoid suggesting the same actor twice.
    pub inserted: Vec<MentionCandidate>,
    /// Local ranges exist only after explicit selection, never from text search.
    bindings: Vec<arkret_sdk::MentionDraftBinding>,
}

impl MentionPickerState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&mut self) {
        self.open = true;
    }

    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.active_range = None;
    }

    pub fn set_query(&mut self, query: String) {
        self.query = query;
    }

    pub fn set_active_token(&mut self, query: String, start: usize, end: usize) {
        self.open = true;
        self.query = query;
        self.active_range = Some((start, end));
    }

    /// Filter `candidates` down to those whose `display_name` or subject
    /// principal matches the current query (case-insensitive substring). The
    /// popover is scroll-bounded by CSS, so the model keeps every match
    /// available; this matters for controllers with more than a handful of
    /// Agents.
    ///
    /// Query matching is a text search over what the user can see, never an
    /// identity comparison: exclusion of already-inserted chips runs over the
    /// complete `AccountId`.
    pub fn filter<'a>(&self, candidates: &'a [MentionCandidate]) -> Vec<&'a MentionCandidate> {
        let q = self.query.trim().to_ascii_lowercase();
        let inserted: std::collections::BTreeSet<&arkret_sdk::AccountId> = self
            .inserted
            .iter()
            .map(|c| &c.subject_account_id)
            .collect();
        candidates
            .iter()
            .filter(|c| !inserted.contains(&c.subject_account_id))
            .filter(|c| {
                if q.is_empty() {
                    true
                } else {
                    c.display_name.to_ascii_lowercase().contains(&q)
                        || c.insert_label.to_ascii_lowercase().contains(&q)
                        || c.subtitle.to_ascii_lowercase().contains(&q)
                        || c.subject_account_id
                            .principal_id
                            .as_str()
                            .to_ascii_lowercase()
                            .contains(&q)
                }
            })
            .collect()
    }

    /// Add a candidate to the `inserted` list. Returns `true` if the
    /// candidate was new, `false` if it was already present.
    pub fn insert(&mut self, candidate: MentionCandidate) -> bool {
        if self
            .inserted
            .iter()
            .any(|existing| existing.subject_account_id == candidate.subject_account_id)
        {
            return false;
        }
        self.inserted.push(candidate);
        true
    }

    /// Drop the chip addressing the given account, if present.
    pub fn remove(&mut self, subject_account_id: &arkret_sdk::AccountId) {
        self.inserted
            .retain(|c| &c.subject_account_id != subject_account_id);
        self.bindings
            .retain(|binding| &binding.subject_account_id != subject_account_id);
    }

    pub fn select(
        &mut self,
        candidate: MentionCandidate,
        draft: &str,
        range: Option<(usize, usize)>,
    ) -> String {
        if self
            .inserted
            .iter()
            .any(|existing| existing.subject_account_id == candidate.subject_account_id)
        {
            return draft.to_owned();
        }
        let updated = replace_active_mention_token(draft, range, candidate.insert_label());
        let start = range
            .filter(|(start, end)| {
                start <= end
                    && *end <= draft.len()
                    && draft.is_char_boundary(*start)
                    && draft.is_char_boundary(*end)
            })
            .map(|(start, _)| start + usize::from(needs_mention_separator(&draft[..start])))
            .unwrap_or_else(|| {
                draft.len()
                    + usize::from(
                        draft
                            .chars()
                            .next_back()
                            .is_some_and(|ch| !ch.is_whitespace()),
                    )
            });
        let token = format!(
            "@{}",
            candidate.insert_label().trim().trim_start_matches('@')
        );
        let Some(binding) = arkret_sdk::MentionDraftBinding::new(
            candidate.subject_account_id.clone(),
            start,
            start + token.len(),
            token,
            &updated,
        ) else {
            return draft.to_owned();
        };
        self.edit(draft, &updated);
        self.bindings.push(binding);
        self.insert(candidate);
        updated
    }

    pub fn edit(&mut self, old: &str, new: &str) {
        self.bindings.retain_mut(|binding| binding.rebase(old, new));
        self.inserted.retain(|candidate| {
            self.bindings
                .iter()
                .any(|binding| binding.subject_account_id == candidate.subject_account_id)
        });
    }

    pub fn bound_candidates(&self, draft: &str) -> Vec<MentionCandidate> {
        self.inserted
            .iter()
            .filter(|candidate| {
                self.bindings.iter().any(|binding| {
                    binding.subject_account_id == candidate.subject_account_id
                        && binding.is_visible_in(draft)
                })
            })
            .cloned()
            .collect()
    }

    /// Clear all picker state — typically called when the user has
    /// sent or discarded the draft.
    pub fn clear(&mut self) {
        self.inserted.clear();
        self.bindings.clear();
        self.query.clear();
        self.open = false;
        self.active_range = None;
    }
}

pub fn active_mention_token_at_end(value: &str) -> Option<(String, usize, usize)> {
    let end = value.len();
    let token_start = value
        .char_indices()
        .rev()
        .find(|(_, ch)| ch.is_whitespace())
        .map(|(idx, ch)| idx + ch.len_utf8())
        .unwrap_or(0);
    let token = &value[token_start..end];
    let at_offset = token.rfind('@')?;
    let start = token_start + at_offset;
    if start > 0 {
        let before = value[..start].chars().next_back();
        if before
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '@'))
        {
            return None;
        }
    }
    let query = &value[start + '@'.len_utf8()..end];
    if query.chars().any(|ch| ch.is_whitespace()) {
        return None;
    }
    Some((query.to_owned(), start, end))
}

/// Detect the reserved current-controller alias without mistaking an email,
/// a longer handle, or an agent selector (`@me/<slug>`) for the self mention.
pub fn contains_self_mention_token(value: &str) -> bool {
    value.match_indices("@me").any(|(start, token)| {
        let end = start + token.len();
        let before = value[..start].chars().next_back();
        let after = value[end..].chars().next();
        let left_boundary = before.is_none_or(|ch| {
            ch.is_whitespace() || matches!(ch, '(' | '[' | '{' | '<' | '"' | '\'')
        });
        let right_boundary = after.is_none_or(|ch| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    ')' | ']' | '}' | '>' | '"' | '\'' | ',' | '.' | ';' | '!' | '?'
                )
        });
        left_boundary && right_boundary
    })
}

// The SDK binds a selected identity only at a token boundary. Preserve that
// boundary when the trigger immediately follows Chinese text or punctuation.
fn needs_mention_separator(before: &str) -> bool {
    before
        .chars()
        .next_back()
        .is_some_and(|ch| !ch.is_whitespace() && !matches!(ch, '(' | '[' | '{' | '<' | '"' | '\''))
}

pub fn replace_active_mention_token(
    value: &str,
    active_range: Option<(usize, usize)>,
    insert_label: &str,
) -> String {
    let mention = format!("@{}", insert_label.trim().trim_start_matches('@'));
    let Some((start, end)) = active_range else {
        let needs_space = value
            .chars()
            .next_back()
            .is_some_and(|ch| !ch.is_whitespace());
        return format!("{value}{}{mention} ", if needs_space { " " } else { "" });
    };
    if start > end
        || end > value.len()
        || !value.is_char_boundary(start)
        || !value.is_char_boundary(end)
    {
        let needs_space = value
            .chars()
            .next_back()
            .is_some_and(|ch| !ch.is_whitespace());
        return format!("{value}{}{mention} ", if needs_space { " " } else { "" });
    }
    let before = &value[..start];
    let after = &value[end..];
    let spacer = if after.chars().next().is_some_and(|ch| ch.is_whitespace()) {
        ""
    } else {
        " "
    };
    let leading = if needs_mention_separator(before) {
        " "
    } else {
        ""
    };
    format!("{before}{leading}{mention}{spacer}{after}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATION: &str = "ak:did_core:web:station.example";
    const OTHER_STATION: &str = "ak:did_core:web:other-station.example";

    fn account(principal: &str, station: &str) -> arkret_sdk::AccountId {
        arkret_sdk::AccountId::new(
            arkret_sdk::DidCoreId::new(principal.to_owned()).unwrap(),
            arkret_sdk::DidCoreId::new(station.to_owned()).unwrap(),
        )
    }

    fn alice() -> MentionCandidate {
        MentionCandidate {
            subject_account_id: account("ak:did_core:web:alice.example", STATION),
            display_name: "Alice".into(),
            insert_label: String::new(),
            subtitle: String::new(),
            is_agent: false,
            is_owned_agent: false,
            controller_subject_account_id: None,
            controller_handle_at_time: String::new(),
            agent_slug_at_time: String::new(),
        }
    }

    fn bob() -> MentionCandidate {
        MentionCandidate {
            subject_account_id: account("ak:did_core:web:bob.example", STATION),
            display_name: "Bob".into(),
            insert_label: String::new(),
            subtitle: String::new(),
            is_agent: false,
            is_owned_agent: false,
            controller_subject_account_id: None,
            controller_handle_at_time: String::new(),
            agent_slug_at_time: String::new(),
        }
    }

    #[test]
    fn picker_filters_by_substring() {
        let mut state = MentionPickerState::new();
        state.set_query("ali".into());
        let candidates = vec![alice(), bob()];
        let filtered = state.filter(&candidates);
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0].subject_account_id,
            account("ak:did_core:web:alice.example", STATION)
        );
    }

    #[test]
    fn picker_filters_agent_candidates_by_selector_label() {
        let mut state = MentionPickerState::new();
        state.set_query("summary".into());
        let candidates = vec![
            alice(),
            MentionCandidate {
                subject_account_id: account("ak:did_core:web:agents.example:summary", STATION),
                display_name: "Summary Assistant".into(),
                insert_label: "alice:example.com/summary".into(),
                subtitle: "agent of alice:example.com".into(),
                is_agent: true,
                is_owned_agent: false,
                controller_subject_account_id: Some(account(
                    "ak:did_core:web:example.com:users:alice",
                    STATION,
                )),
                controller_handle_at_time: "alice:example.com".into(),
                agent_slug_at_time: "summary".into(),
            },
        ];
        let filtered = state.filter(&candidates);
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0].subject_account_id,
            account("ak:did_core:web:agents.example:summary", STATION)
        );
        assert_eq!(filtered[0].insert_label(), "alice:example.com/summary");
    }

    #[test]
    fn picker_hides_already_inserted_candidates() {
        let mut state = MentionPickerState::new();
        state.insert(alice());
        let candidates = vec![alice(), bob()];
        let filtered = state.filter(&candidates);
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0].subject_account_id,
            account("ak:did_core:web:bob.example", STATION)
        );
    }

    /// `identity-handles.md §3.8` — chip identity is the whole account. The
    /// same principal hosted by another Station is a different candidate: it
    /// stays selectable, inserts separately, and is removed independently.
    #[test]
    fn picker_treats_the_same_principal_at_another_station_as_a_distinct_candidate() {
        let mut elsewhere = alice();
        elsewhere.subject_account_id = account("ak:did_core:web:alice.example", OTHER_STATION);

        let mut state = MentionPickerState::new();
        assert!(state.insert(alice()));
        assert!(state.insert(elsewhere.clone()));
        assert_eq!(state.inserted.len(), 2);

        let candidates = vec![alice(), elsewhere.clone()];
        assert!(state.filter(&candidates).is_empty());

        state.remove(&elsewhere.subject_account_id);
        assert_eq!(state.inserted.len(), 1);
        assert_eq!(
            state.inserted[0].subject_account_id,
            account("ak:did_core:web:alice.example", STATION)
        );
    }

    #[test]
    fn picker_keeps_all_owned_agent_matches_available() {
        let candidates = (0..12)
            .map(|index| MentionCandidate {
                subject_account_id: account(
                    &format!("ak:did_core:web:agents.example:agent-{index}"),
                    STATION,
                ),
                display_name: format!("agent-{index}"),
                insert_label: format!("me/agent-{index}"),
                subtitle: "Your agent".to_owned(),
                is_agent: true,
                is_owned_agent: false,
                controller_subject_account_id: Some(account(
                    "ak:did_core:web:alice.example",
                    STATION,
                )),
                controller_handle_at_time: "alice:example.com".to_owned(),
                agent_slug_at_time: format!("agent-{index}"),
            })
            .collect::<Vec<_>>();
        assert_eq!(MentionPickerState::new().filter(&candidates).len(), 12);
    }

    #[test]
    fn insert_is_idempotent() {
        let mut state = MentionPickerState::new();
        assert!(state.insert(alice()));
        assert!(!state.insert(alice()));
        assert_eq!(state.inserted.len(), 1);
    }

    #[test]
    fn clear_removes_all_picker_state() {
        let mut state = MentionPickerState::new();
        state.insert(alice());
        state.set_active_token("ali".to_owned(), 6, 10);

        state.clear();

        assert_eq!(state, MentionPickerState::new());
    }

    #[test]
    fn active_mention_token_tracks_query_at_current_input_end() {
        assert_eq!(
            active_mention_token_at_end("hello @bo"),
            Some(("bo".to_owned(), 6, 9))
        );
        assert_eq!(
            active_mention_token_at_end("hello (@ali"),
            Some(("ali".to_owned(), 7, 11))
        );
        assert!(active_mention_token_at_end("email@host").is_none());
        assert!(active_mention_token_at_end("hello @bob done").is_none());
    }

    #[test]
    fn selecting_inside_chinese_text_keeps_identity_and_suffix() {
        let draft = "💬 请@b看一下";
        let end = draft.find('看').unwrap();
        let (_, start, _) = active_mention_token_at_end(&draft[..end]).unwrap();
        let mut picker = MentionPickerState::new();
        let selected = picker.select(bob(), draft, Some((start, end)));
        assert_eq!(selected, "💬 请 @Bob 看一下");
        assert_eq!(picker.bound_candidates(&selected), vec![bob()]);
    }

    #[test]
    fn self_alias_requires_an_exact_standalone_token() {
        assert!(contains_self_mention_token("ping @me"));
        assert!(contains_self_mention_token("ping (@me), please"));
        assert!(!contains_self_mention_token("mail@me"));
        assert!(!contains_self_mention_token("@media"));
        assert!(!contains_self_mention_token("@me:example.com"));
        assert!(!contains_self_mention_token("ask @me/summary"));
    }

    #[test]
    fn replace_active_mention_token_replaces_in_place() {
        assert_eq!(
            replace_active_mention_token("hello @bo", Some((6, 9)), "bob:local.host"),
            "hello @bob:local.host "
        );
        assert_eq!(
            replace_active_mention_token("@bo please", Some((0, 3)), "bob:local.host"),
            "@bob:local.host please"
        );
        assert_eq!(
            replace_active_mention_token("hello", None, "bob:local.host"),
            "hello @bob:local.host "
        );
    }

    #[test]
    fn selected_ranges_survive_external_edits_but_not_token_edits_or_chip_removal() {
        let mut state = MentionPickerState::new();
        let mut candidate = alice();
        candidate.is_agent = true;
        candidate.insert_label = "me/aa".into();
        let draft = state.select(candidate.clone(), "ask @me/a", Some((4, 9)));
        assert_eq!(draft, "ask @me/aa ");
        assert_eq!(state.bound_candidates(&draft), vec![candidate.clone()]);
        let shifted = format!("prefix {draft}");
        state.edit(&draft, &shifted);
        assert_eq!(state.bound_candidates(&shifted).len(), 1);
        let edited = shifted.replace("@me/aa", "@me/aa-extra @me/aa");
        state.edit(&shifted, &edited);
        assert!(state.bound_candidates(&edited).is_empty());
        assert!(state.inserted.is_empty());
        let selected_again = state.select(candidate.clone(), &edited, None);
        assert_eq!(state.bound_candidates(&selected_again).len(), 1);
        state.remove(&candidate.subject_account_id);
        assert!(state.bound_candidates(&selected_again).is_empty());
    }

    #[test]
    fn same_label_at_different_stations_has_separate_selected_ranges() {
        let mut first = alice();
        first.is_agent = true;
        first.insert_label = "me/aa".into();
        let mut second = first.clone();
        second.subject_account_id.station_id = arkret_sdk::DidCoreId::new(OTHER_STATION).unwrap();
        let mut state = MentionPickerState::new();
        let draft = state.select(first.clone(), "", None);
        let draft = state.select(second.clone(), &draft, None);
        assert_eq!(state.bound_candidates(&draft).len(), 2);
        state.remove(&first.subject_account_id);
        assert_eq!(state.bound_candidates(&draft), vec![second]);
    }
}
