use super::*;

pub(crate) const CALENDAR_PROFILE_FIELD: &str = "profile";
pub(crate) const CALENDAR_PROFILE_REFS_FIELD: &str = "profile_refs";
pub(crate) const CALENDAR_LOCATION_PRIVATE_PATH: &str = "metadata.fields.calendar.location";
/// The single schedule namespace and its activation ref, always patched as a
/// pair.
pub(crate) const CALENDAR_SUBTREE_PATH: &str = "metadata.fields.calendar";
pub(crate) const CALENDAR_SCHEMA_REFS_PATH: &str = "schema_refs";

/// TZDB release new schedules pin when the editor has no explicit choice.
/// Must be one of `calendar-timezone-registry.json` release rows.
pub(crate) const DEFAULT_CALENDAR_TZDB_VERSION: &str = arkret_sdk::EXECUTABLE_CALENDAR_TZDB_VERSION;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CalendarCardFields {
    pub(crate) start: String,
    pub(crate) end: String,
    pub(crate) timezone: String,
    /// IANA TZDB release the schedule pins. Signed with the schedule so a
    /// receiver never resolves the zone with its own installed release.
    pub(crate) tzdb_version: String,
    pub(crate) all_day: bool,
    /// `confirmed | tentative | cancelled`. Required with no implicit default,
    /// and distinct from the Strand `stage` / `state` axes.
    pub(crate) status: String,
    pub(crate) recurrence_frequency: String,
    pub(crate) recurrence_interval: String,
    pub(crate) recurrence_by_day: String,
    pub(crate) recurrence_by_month: String,
    pub(crate) recurrence_by_month_day: String,
    pub(crate) recurrence_by_set_position: String,
    pub(crate) recurrence_first_day_of_week: String,
    pub(crate) recurrence_count: String,
    pub(crate) recurrence_until: String,
    pub(crate) location: String,
    pub(crate) location_locked: bool,
    /// Exact projected value retained when the user does not edit the location,
    /// including encrypted envelopes and multi-field plaintext locations.
    pub(crate) location_source: Option<Value>,
    pub(crate) call_id: String,
    /// JSON array editor preserves attendee roles and display-name snapshots.
    pub(crate) attendees_json: String,
    /// Preserve exact instance overrides while editing other schedule fields.
    pub(crate) occurrence_overrides_json: String,
}

impl CalendarCardFields {
    pub(crate) fn has_schedule(&self) -> bool {
        !self.start.trim().is_empty()
            || !self.end.trim().is_empty()
            || !self.timezone.trim().is_empty()
            || self.all_day
            || !self.recurrence_frequency.trim().is_empty()
            || !self.recurrence_interval.trim().is_empty()
            || !self.recurrence_by_day.trim().is_empty()
            || !self.recurrence_by_month.trim().is_empty()
            || !self.recurrence_by_month_day.trim().is_empty()
            || !self.recurrence_by_set_position.trim().is_empty()
            || !self.recurrence_first_day_of_week.trim().is_empty()
            || !self.recurrence_count.trim().is_empty()
            || !self.recurrence_until.trim().is_empty()
            || !self.location.trim().is_empty()
            || self.location_locked
            || !self.call_id.trim().is_empty()
            || !self.attendees_json.trim().is_empty()
            || !self.occurrence_overrides_json.trim().is_empty()
    }

    pub(crate) fn has_editable_schedule(&self) -> bool {
        !self.start.trim().is_empty()
            || !self.end.trim().is_empty()
            || !self.timezone.trim().is_empty()
            || self.all_day
            || !self.recurrence_frequency.trim().is_empty()
            || !self.recurrence_interval.trim().is_empty()
            || !self.recurrence_by_day.trim().is_empty()
            || !self.recurrence_by_month.trim().is_empty()
            || !self.recurrence_by_month_day.trim().is_empty()
            || !self.recurrence_by_set_position.trim().is_empty()
            || !self.recurrence_first_day_of_week.trim().is_empty()
            || !self.recurrence_count.trim().is_empty()
            || !self.recurrence_until.trim().is_empty()
            || !self.location.trim().is_empty()
            || !self.call_id.trim().is_empty()
            || !self.attendees_json.trim().is_empty()
            || !self.occurrence_overrides_json.trim().is_empty()
    }

    pub(crate) fn recurrence_label(&self) -> String {
        let frequency = self.recurrence_frequency.trim();
        if frequency.is_empty() {
            return String::new();
        }
        let mut parts = vec![frequency.to_owned()];
        if !self.recurrence_interval.trim().is_empty() {
            parts.push(format!("every {}", self.recurrence_interval.trim()));
        }
        if !self.recurrence_by_day.trim().is_empty() {
            parts.push(self.recurrence_by_day.trim().to_owned());
        }
        if !self.recurrence_by_month.trim().is_empty() {
            parts.push(format!("months {}", self.recurrence_by_month.trim()));
        }
        if !self.recurrence_by_month_day.trim().is_empty() {
            parts.push(format!(
                "month days {}",
                self.recurrence_by_month_day.trim()
            ));
        }
        if !self.recurrence_by_set_position.trim().is_empty() {
            parts.push(format!(
                "positions {}",
                self.recurrence_by_set_position.trim()
            ));
        }
        if !self.recurrence_count.trim().is_empty() {
            parts.push(format!("{} times", self.recurrence_count.trim()));
        }
        if !self.recurrence_until.trim().is_empty() {
            parts.push(format!("until {}", self.recurrence_until.trim()));
        }
        parts.join(" · ")
    }
}

/// Reads the schedule out of Strand `metadata.fields`.
///
/// The subtree lives under a single `calendar` namespace, activated by
/// `ak.schema.calendar_event.v1` in `schema_refs`. Flat schedule keys at the
/// `metadata.fields` root are a rejected pre-closure shape, so they are not
/// read back here — treating them as a schedule would resurrect the guess-by
/// -field-presence activation the wire now forbids.
pub(crate) fn calendar_fields_from_metadata(
    fields: &Map<String, Value>,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    strand_id: &str,
) -> CalendarCardFields {
    static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);
    let fields = fields
        .get(arkret_sdk::CALENDAR_METADATA_FIELDS_NAMESPACE)
        .and_then(Value::as_object)
        .unwrap_or(&EMPTY);
    let recurrence = fields.get("recurrence").and_then(Value::as_object);
    let location_value = fields.get("location");
    let (location, location_locked) =
        calendar_location_display_value(location_value, decrypt_ctx, strand_id);
    CalendarCardFields {
        start: fields
            .get("start")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        end: fields
            .get("end")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        timezone: fields
            .get("timezone")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        tzdb_version: fields
            .get("tzdb_version")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_CALENDAR_TZDB_VERSION)
            .to_owned(),
        all_day: fields
            .get("all_day")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        status: fields
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("confirmed")
            .to_owned(),
        recurrence_frequency: recurrence
            .and_then(|value| value.get("frequency"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        recurrence_interval: recurrence
            .and_then(|value| value.get("interval"))
            .and_then(Value::as_u64)
            .map(|value| value.to_string())
            .unwrap_or_default(),
        recurrence_by_day: recurrence
            .and_then(|value| value.get("by_day"))
            .and_then(Value::as_array)
            .map(|days| {
                days.iter()
                    .filter_map(|day| {
                        let weekday = day.get("day").and_then(Value::as_str)?;
                        let nth = day.get("nth_of_period").and_then(Value::as_i64);
                        Some(match nth {
                            Some(nth) => format!("{nth}{}", weekday.to_ascii_uppercase()),
                            None => weekday.to_ascii_uppercase(),
                        })
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default(),
        recurrence_by_month: recurrence
            .and_then(|value| value.get("by_month"))
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default(),
        recurrence_by_month_day: recurrence
            .and_then(|value| value.get("by_month_day"))
            .and_then(Value::as_array)
            .map(|values| format_integer_array(values))
            .unwrap_or_default(),
        recurrence_by_set_position: recurrence
            .and_then(|value| value.get("by_set_position"))
            .and_then(Value::as_array)
            .map(|values| format_integer_array(values))
            .unwrap_or_default(),
        recurrence_first_day_of_week: recurrence
            .and_then(|value| value.get("first_day_of_week"))
            .and_then(Value::as_str)
            .map(str::to_ascii_uppercase)
            .unwrap_or_default(),
        recurrence_count: recurrence
            .and_then(|value| value.get("count"))
            .and_then(Value::as_u64)
            .map(|value| value.to_string())
            .unwrap_or_default(),
        recurrence_until: recurrence
            .and_then(|value| value.get("until"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        location,
        location_locked,
        location_source: location_value.cloned(),
        call_id: fields
            .get("call_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        occurrence_overrides_json: fields
            .get("occurrence_overrides")
            .and_then(|value| serde_json::to_string(value).ok())
            .unwrap_or_default(),
        attendees_json: fields
            .get("attendees")
            .and_then(Value::as_array)
            .filter(|attendees| !attendees.is_empty())
            .and_then(|attendees| serde_json::to_string(attendees).ok())
            .unwrap_or_default(),
    }
}

fn format_integer_array(values: &[Value]) -> String {
    values
        .iter()
        .filter_map(Value::as_i64)
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// True when the touched `metadata.fields` carry the schedule.
///
/// Only the single `calendar` namespace counts. Flat schedule keys and the
/// `profile` / `profile_refs` impostors are deliberately excluded: reading them
/// back would reintroduce guess-by-field-presence activation.
pub(crate) fn fields_have_calendar_keys(fields: &Map<String, Value>) -> bool {
    fields.contains_key(arkret_sdk::CALENDAR_METADATA_FIELDS_NAMESPACE)
}

/// Builds the `ak.strand.update` patch entries for the card's schedule.
///
/// Activation is one canonical pair: `schema_refs` containing
/// `ak.schema.calendar_event.v1` and the whole schedule under
/// `metadata.fields.calendar`. The two are always written and cleared
/// together, because a lone ref or a lone subtree is rejected as
/// `calendar_activation_mismatch` on the post-patch object.
pub(crate) fn calendar_patch_entries(
    patch: &mut Map<String, Value>,
    current: &CalendarCardFields,
    draft: &CalendarCardFields,
) -> Result<(), String> {
    // An unrelated content edit must neither acquire calendar field authority
    // nor create a schedule revision (and invalidate an RSVP basis).
    if current == draft {
        return Ok(());
    }
    if !current.has_schedule() && !draft.has_editable_schedule() {
        return Ok(());
    }
    if !draft.has_editable_schedule() {
        // Ref and subtree are cleared in the same patch: unsetting only one
        // side would leave the object in the mismatch state.
        patch.insert(CALENDAR_SUBTREE_PATH.to_owned(), json!({ "$op": "unset" }));
        patch.insert(
            CALENDAR_SCHEMA_REFS_PATH.to_owned(),
            json!({ "$op": "unset" }),
        );
        return Ok(());
    }

    let event_fields = calendar_event_fields_from_draft(draft)?;
    let event_value = serde_json::to_value(&event_fields)
        .map_err(|err| format!("calendar fields serialize failed: {err}"))?;
    validate_calendar_event_value(&event_value)?;

    patch.insert(
        CALENDAR_SCHEMA_REFS_PATH.to_owned(),
        json!({ "$op": "set", "value": [arkret_sdk::SchemaId::CALENDAR_EVENT_V1] }),
    );
    // The subtree is one atomic patch value. Patch paths may not overlap, so
    // emitting both `metadata.fields.calendar` and its `.location` child in
    // the same Event is a `patch_atomic_conflict`. The E2EE pipeline discovers
    // the nested location and replaces it in this parent value before submit.
    patch.insert(
        CALENDAR_SUBTREE_PATH.to_owned(),
        json!({ "$op": "set", "value": event_value }),
    );
    Ok(())
}

pub(crate) fn calendar_event_fields_from_draft(
    draft: &CalendarCardFields,
) -> Result<arkret_sdk::CalendarEventFields, String> {
    let start = canonical_calendar_date_time(
        "start",
        &required_calendar_field("start", &draft.start)?,
        draft.all_day,
    )?;
    let end = canonical_calendar_date_time(
        "end",
        &required_calendar_field("end", &draft.end)?,
        draft.all_day,
    )?;
    let timezone = required_calendar_field("timezone", &draft.timezone)?;
    validate_calendar_time_order(&start, &end, draft.all_day)?;
    let tzdb_version = if draft.tzdb_version.trim().is_empty() {
        DEFAULT_CALENDAR_TZDB_VERSION.to_owned()
    } else {
        draft.tzdb_version.trim().to_owned()
    };
    let status = calendar_status_from_text(&draft.status)?;
    let fields = arkret_sdk::CalendarEventFields {
        start,
        end,
        timezone,
        tzdb_version,
        all_day: draft.all_day,
        status,
        recurrence: recurrence_from_card(draft)?,
        location: location_value_from_card(draft)?,
        call_id: parse_calendar_call_id(&draft.call_id)?,
        attendees: parse_calendar_attendees(&draft.attendees_json)?.into(),
        occurrence_overrides: if draft.occurrence_overrides_json.trim().is_empty() {
            None
        } else {
            Some(
                serde_json::from_str(&draft.occurrence_overrides_json)
                    .map_err(|error| format!("invalid instance overrides: {error}"))?,
            )
        },
    };
    fields
        .validate_original_override_keys()
        .map_err(|error| format!("invalid original occurrence key: {error}"))?;
    fields
        .validate()
        .map_err(|err| format!("calendar schedule is invalid: {err}"))?;
    Ok(fields)
}

fn canonical_calendar_date_time(field: &str, value: &str, all_day: bool) -> Result<String, String> {
    if all_day {
        return value
            .split('T')
            .next()
            .filter(|date| date.len() == 10)
            .map(str::to_owned)
            .ok_or_else(|| format!("calendar {field} must be YYYY-MM-DD"));
    }
    let mut local = value.trim().trim_end_matches('Z').to_owned();
    if let Some(dot) = local.find('.') {
        let suffix = local[dot..].to_owned();
        let offset = suffix
            .find(['+', '-'])
            .map(|index| suffix[index..].to_owned());
        local.truncate(dot);
        if let Some(offset) = offset {
            local.push_str(&offset);
        }
    }
    if let Some(index) = local.rfind('+')
        && index > 10
    {
        local.truncate(index);
    }
    if let Some(index) = local.rfind('-')
        && index > 10
    {
        local.truncate(index);
    }
    (local.len() == 19)
        .then_some(local)
        .ok_or_else(|| format!("calendar {field} must be YYYY-MM-DDTHH:mm:ss"))
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn calendar_rsvp_operation(
    realm_id: &str,
    actor_id: &str,
    strand_id: &str,
    status: &str,
    occurrence: &str,
    calendar: &CalendarCardFields,
    schedule_basis_refs: Vec<arkret_sdk::EventId>,
) -> anyhow::Result<crate::operation::LocalOperation> {
    let [schedule_basis_event] = schedule_basis_refs.as_slice() else {
        anyhow::bail!("calendar_schedule_unavailable - expected exactly one schedule Event");
    };
    let calendar_fields = calendar_event_fields_from_draft(calendar).map_err(anyhow::Error::msg)?;
    crate::calendar::build_calendar_rsvp_event(
        realm_id,
        &crate::mls_api_helpers::local_account_actor_id(actor_id)?,
        strand_id,
        status,
        (!occurrence.trim().is_empty() && !calendar.recurrence_frequency.trim().is_empty())
            .then_some(occurrence.trim()),
        &calendar_fields,
        schedule_basis_event.clone(),
    )
}

pub(crate) fn calendar_occurrence_hint(calendar: &CalendarCardFields) -> String {
    let start = calendar.start.trim();
    if start.is_empty() {
        return String::new();
    }
    if calendar.all_day {
        return start.split('T').next().unwrap_or(start).to_owned();
    }
    let timezone = calendar.timezone.trim();
    if timezone.is_empty() {
        return start.to_owned();
    }
    format!("{start}[{timezone}]")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CalendarAgendaItem {
    pub(crate) occurrence: String,
    pub(crate) local_start: String,
    pub(crate) local_end: String,
    pub(crate) location: Option<String>,
    pub(crate) call_id: Option<arkret_sdk::CallId>,
    pub(crate) cancelled: bool,
}

/// Expands the next 90 days through the shared Calendar time API. The UI never
/// slices schedule strings or reimplements recurrence/TZDB/DST behavior.
pub(crate) fn calendar_agenda(
    calendar: &CalendarCardFields,
    schedule_revision_basis: &[String],
    now: arkret_canonical::Timestamp,
) -> Result<Vec<CalendarAgendaItem>, String> {
    let fields = calendar_event_fields_from_draft(calendar)?;
    let basis = schedule_revision_basis
        .iter()
        .map(|source| arkret_sdk::Hash::new(source.clone()).map_err(|err| err.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let [schedule_source] = basis.as_slice() else {
        return Err("calendar agenda requires exactly one schedule winner".to_owned());
    };
    let page = fields
        .expand_occurrences_between_instants(
            now,
            now + jiff::SignedDuration::from_hours((90) * 24),
            20,
            vec![schedule_source.clone()],
        )
        .map_err(|err| err.to_string())?;
    Ok(page
        .occurrences
        .into_iter()
        .map(|occurrence| CalendarAgendaItem {
            occurrence: occurrence.occurrence,
            local_start: occurrence.local_start,
            local_end: occurrence.local_end,
            location: occurrence.location.map(|location| match location {
                arkret_sdk::CalendarEventLocation::Plaintext(location) => {
                    [location.title, location.address, location.uri]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" · ")
                }
                arkret_sdk::CalendarEventLocation::Encrypted(_) => {
                    MLS_LOCKED_FIELD_PLACEHOLDER.to_owned()
                }
            }),
            call_id: occurrence.call_id,
            cancelled: false,
        })
        .collect())
}

/// Cancelled instances remain visible as cancelled, with an explicit restore
/// action. They are never returned by the effective SDK occurrence expansion.
pub(crate) fn calendar_display_agenda(
    calendar: &CalendarCardFields,
    basis: &[String],
    now: arkret_canonical::Timestamp,
) -> Result<Vec<CalendarAgendaItem>, String> {
    let fields = calendar_event_fields_from_draft(calendar)?;
    let cancelled = fields
        .occurrence_overrides
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|item| item.status == arkret_sdk::CalendarOccurrenceOverrideStatus::Cancelled)
        .map(|item| item.occurrence_key.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let mut items = calendar_agenda(calendar, basis, now)?;
    if !cancelled.is_empty() {
        let mut original = calendar.clone();
        original.occurrence_overrides_json.clear();
        for mut item in calendar_agenda(&original, basis, now)? {
            if cancelled.contains(item.occurrence.as_str()) {
                item.cancelled = true;
                items.push(item);
            }
        }
    }
    items.sort_by(|left, right| {
        left.local_start
            .cmp(&right.local_start)
            .then(left.occurrence.cmp(&right.occurrence))
    });
    Ok(items)
}

/// Edit one original occurrence while retaining every independent instance.
/// None restores this instance to its series schedule; cancelling carries no
/// replacement fields. The SDK owns real-key membership and temporal checks.
pub(crate) fn calendar_with_occurrence_override(
    calendar: &CalendarCardFields,
    occurrence_key: &str,
    replacement: Option<arkret_sdk::CalendarOccurrenceOverride>,
) -> Result<CalendarCardFields, String> {
    let mut fields = calendar_event_fields_from_draft(calendar)?;
    let mut overrides = fields.occurrence_overrides.take().unwrap_or_default();
    overrides.retain(|item| item.occurrence_key != occurrence_key);
    if let Some(replacement) = replacement {
        if replacement.occurrence_key != occurrence_key {
            return Err("instance edit differs from its original occurrence".into());
        }
        overrides.push(replacement);
    }
    overrides.sort_by(|left, right| {
        left.occurrence_key
            .as_bytes()
            .cmp(right.occurrence_key.as_bytes())
    });
    fields.occurrence_overrides = (!overrides.is_empty()).then_some(overrides);
    fields
        .validate_original_override_keys()
        .map_err(|error| error.to_string())?;
    fields.validate().map_err(|error| error.to_string())?;
    let mut draft = calendar.clone();
    draft.occurrence_overrides_json = match fields.occurrence_overrides {
        Some(overrides) => serde_json::to_string(&overrides).map_err(|error| error.to_string())?,
        None => String::new(),
    };
    Ok(draft)
}

fn calendar_status_from_text(value: &str) -> Result<arkret_sdk::CalendarStatus, String> {
    match value.trim() {
        "" | "confirmed" => Ok(arkret_sdk::CalendarStatus::Confirmed),
        "tentative" => Ok(arkret_sdk::CalendarStatus::Tentative),
        "cancelled" => Ok(arkret_sdk::CalendarStatus::Cancelled),
        other => Err(format!("unknown calendar status: {other}")),
    }
}

fn required_calendar_field(field: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err(format!("calendar {field} is required"))
    } else {
        Ok(trimmed.to_owned())
    }
}

fn validate_calendar_time_order(start: &str, end: &str, all_day: bool) -> Result<(), String> {
    if all_day {
        let start = jiff::civil::Date::strptime("%Y-%m-%d", start)
            .map_err(|err| format!("all-day calendar start must be YYYY-MM-DD: {err}"))?;
        let end = jiff::civil::Date::strptime("%Y-%m-%d", end)
            .map_err(|err| format!("all-day calendar end must be YYYY-MM-DD: {err}"))?;
        // The interval is half-open [start, end), so a single-day event spells
        // end as the following date.
        if end <= start {
            return Err(
                "all-day calendar end must be strictly later than start; a single-day event uses the following date"
                    .to_owned(),
            );
        }
        return Ok(());
    }
    // Timed anchors are whole-second LocalDateTime in the event timezone; the
    // wire no longer carries an absolute instant here.
    let start_dt = jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", start)
        .map_err(|err| format!("calendar start must be YYYY-MM-DDTHH:mm:ss: {err}"))?;
    let end_dt = jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", end)
        .map_err(|err| format!("calendar end must be YYYY-MM-DDTHH:mm:ss: {err}"))?;
    if end_dt <= start_dt {
        return Err("calendar end must be after start".to_owned());
    }
    Ok(())
}

fn recurrence_from_card(
    calendar: &CalendarCardFields,
) -> Result<Option<arkret_sdk::CalendarRecurrence>, String> {
    let frequency = calendar.recurrence_frequency.trim();
    let has_recurrence = !frequency.is_empty()
        || !calendar.recurrence_interval.trim().is_empty()
        || !calendar.recurrence_by_day.trim().is_empty()
        || !calendar.recurrence_by_month.trim().is_empty()
        || !calendar.recurrence_by_month_day.trim().is_empty()
        || !calendar.recurrence_by_set_position.trim().is_empty()
        || !calendar.recurrence_first_day_of_week.trim().is_empty()
        || !calendar.recurrence_count.trim().is_empty()
        || !calendar.recurrence_until.trim().is_empty();
    if !has_recurrence {
        return Ok(None);
    }
    let frequency = parse_recurrence_frequency(frequency)?;
    let interval = parse_optional_u64("recurrence interval", &calendar.recurrence_interval)?;
    let by_day = parse_recurrence_weekdays(&calendar.recurrence_by_day)?;
    let by_month =
        parse_optional_string_list("recurrence by_month", &calendar.recurrence_by_month)?;
    let by_month_day = parse_optional_integer_list::<i8>(
        "recurrence by_month_day",
        &calendar.recurrence_by_month_day,
    )?;
    let by_set_position = parse_optional_integer_list::<i16>(
        "recurrence by_set_position",
        &calendar.recurrence_by_set_position,
    )?;
    let first_day_of_week =
        parse_optional_recurrence_weekday(&calendar.recurrence_first_day_of_week)?;
    let count = parse_optional_u64("recurrence count", &calendar.recurrence_count)?;
    if let Some(count) = count
        && !(1..=10_000).contains(&count)
    {
        return Err("recurrence count must be between 1 and 10000".to_owned());
    }
    let until = calendar.recurrence_until.trim();
    let until = if until.is_empty() {
        None
    } else {
        if until.ends_with('Z') || until.contains('+') {
            return Err("recurrence until must not contain a UTC offset or Z suffix".to_owned());
        }
        if calendar.all_day {
            jiff::civil::Date::strptime("%Y-%m-%d", until)
                .map_err(|err| format!("all-day recurrence until must be a date: {err}"))?;
        } else {
            jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", until).map_err(|err| {
                format!("recurrence until must be a whole-second local date-time: {err}")
            })?;
        }
        Some(until.to_owned())
    };
    if count.is_some() && until.is_some() {
        return Err("recurrence count and until are mutually exclusive".to_owned());
    }
    Ok(Some(arkret_sdk::CalendarRecurrence {
        frequency,
        interval,
        by_day,
        by_month,
        by_month_day,
        by_set_position,
        first_day_of_week,
        count,
        until,
    }))
}

fn parse_recurrence_frequency(value: &str) -> Result<arkret_sdk::RecurrenceFrequency, String> {
    match value.trim().to_ascii_uppercase().as_str() {
        "DAILY" => Ok(arkret_sdk::RecurrenceFrequency::Daily),
        "WEEKLY" => Ok(arkret_sdk::RecurrenceFrequency::Weekly),
        "MONTHLY" => Ok(arkret_sdk::RecurrenceFrequency::Monthly),
        "YEARLY" => Ok(arkret_sdk::RecurrenceFrequency::Yearly),
        _ => Err("recurrence frequency must be DAILY, WEEKLY, MONTHLY, or YEARLY".to_owned()),
    }
}

fn parse_recurrence_weekdays(
    value: &str,
) -> Result<Vec<arkret_sdk::CalendarRecurrenceDay>, String> {
    let mut days = Vec::new();
    for day in value
        .split(',')
        .map(|day| day.trim().to_ascii_uppercase())
        .filter(|day| !day.is_empty())
    {
        if day.len() < 2 {
            return Err(format!("unsupported recurrence weekday {day}"));
        }
        let (nth, weekday) = day.split_at(day.len() - 2);
        let parsed = match weekday {
            "MO" => arkret_sdk::RecurrenceWeekday::Mo,
            "TU" => arkret_sdk::RecurrenceWeekday::Tu,
            "WE" => arkret_sdk::RecurrenceWeekday::We,
            "TH" => arkret_sdk::RecurrenceWeekday::Th,
            "FR" => arkret_sdk::RecurrenceWeekday::Fr,
            "SA" => arkret_sdk::RecurrenceWeekday::Sa,
            "SU" => arkret_sdk::RecurrenceWeekday::Su,
            _ => return Err(format!("unsupported recurrence weekday {day}")),
        };
        let nth_of_period = if nth.is_empty() {
            None
        } else {
            let value = nth
                .parse::<i16>()
                .map_err(|err| format!("invalid recurrence ordinal {nth}: {err}"))?;
            if value == 0 || !(-366..=366).contains(&value) {
                return Err("recurrence ordinal must be in -366..=-1 or 1..=366".to_owned());
            }
            Some(value)
        };
        let parsed = arkret_sdk::CalendarRecurrenceDay {
            day: parsed,
            nth_of_period,
        };
        if days.contains(&parsed) {
            return Err(format!("duplicate recurrence by_day value {day}"));
        }
        days.push(parsed);
    }
    Ok(days)
}

fn parse_optional_recurrence_weekday(
    value: &str,
) -> Result<Option<arkret_sdk::RecurrenceWeekday>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let parsed = parse_recurrence_weekdays(value)?;
    if parsed.len() != 1 || parsed[0].nth_of_period.is_some() {
        return Err("first_day_of_week must be one of MO, TU, WE, TH, FR, SA, SU".to_owned());
    }
    Ok(Some(parsed[0].day))
}

fn parse_optional_string_list(field: &str, value: &str) -> Result<Option<Vec<String>>, String> {
    let values = value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if values.is_empty() {
        return Ok(None);
    }
    let unique = values.iter().collect::<std::collections::BTreeSet<_>>();
    if unique.len() != values.len() {
        return Err(format!("{field} must not contain duplicates"));
    }
    Ok(Some(values))
}

fn parse_optional_integer_list<T>(field: &str, value: &str) -> Result<Option<Vec<T>>, String>
where
    T: std::str::FromStr + Ord + Copy,
    T::Err: std::fmt::Display,
{
    let values = value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<T>()
                .map_err(|err| format!("{field} contains an invalid integer {value}: {err}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if values.is_empty() {
        return Ok(None);
    }
    let unique = values
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if unique.len() != values.len() {
        return Err(format!("{field} must not contain duplicates"));
    }
    Ok(Some(values))
}

fn parse_optional_u64(field: &str, value: &str) -> Result<Option<u64>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<u64>()
        .map_err(|err| format!("{field} must be an integer: {err}"))?;
    if parsed == 0 {
        return Err(format!("{field} must be at least 1"));
    }
    Ok(Some(parsed))
}

fn location_value_from_card(
    calendar: &CalendarCardFields,
) -> Result<Option<arkret_sdk::CalendarEventLocation>, String> {
    if let Some(source) = &calendar.location_source {
        let source_label = calendar_location_plaintext_label(source);
        if calendar.location_locked || source_label == calendar.location.trim() {
            return serde_json::from_value(source.clone())
                .map(Some)
                .map_err(|err| format!("projected calendar location is invalid: {err}"));
        }
    }
    Ok(location_value_from_text(&calendar.location))
}

fn location_value_from_text(value: &str) -> Option<arkret_sdk::CalendarEventLocation> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| {
        arkret_sdk::CalendarEventLocation::Plaintext(arkret_sdk::CalendarLocation {
            title: Some(trimmed.to_owned()),
            address: None,
            geo_uri: None,
            uri: None,
        })
    })
}

fn parse_calendar_call_id(value: &str) -> Result<Option<arkret_sdk::CallId>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    arkret_sdk::CallId::new(value.to_owned())
        .map(Some)
        .map_err(|err| format!("calendar call_id is invalid: {err}"))
}

fn parse_calendar_attendees(value: &str) -> Result<Vec<arkret_sdk::CalendarAttendee>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(value)
        .map_err(|err| format!("calendar attendees must be a JSON array: {err}"))
}

pub(crate) fn calendar_fields_from_metadata_and_event(
    fields: &Map<String, Value>,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    strand_id: &str,
    event: Option<&Value>,
) -> CalendarCardFields {
    let mut calendar = calendar_fields_from_metadata(fields, decrypt_ctx, strand_id);
    let Some(event) = event else {
        return calendar;
    };
    let Some(envelope) = fields
        .get(arkret_sdk::CALENDAR_METADATA_FIELDS_NAMESPACE)
        .and_then(|calendar| calendar.get("location"))
        .filter(|value| value_is_mls_envelope(value))
    else {
        return calendar;
    };
    let location = decrypt_ctx
        .and_then(|ctx| {
            private_strand_event_field_value(
                ctx,
                event,
                strand_id,
                CALENDAR_LOCATION_PRIVATE_PATH,
                envelope,
            )
        })
        .and_then(|value| serde_json::from_value::<arkret_sdk::CalendarLocation>(value).ok())
        .filter(|location| location.validate().is_ok());
    if let Some(location) = location {
        install_authenticated_calendar_location(&mut calendar, location);
    } else {
        calendar.location.clear();
        calendar.location_locked = true;
    }
    calendar
}

pub(crate) fn install_authenticated_calendar_location(
    calendar: &mut CalendarCardFields,
    location: arkret_sdk::CalendarLocation,
) {
    if let Ok(value) = serde_json::to_value(location) {
        calendar.location = calendar_location_plaintext_label(&value);
        calendar.location_source = Some(value);
        calendar.location_locked = false;
    }
}

fn calendar_location_display_value(
    value: Option<&Value>,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    strand_id: &str,
) -> (String, bool) {
    let Some(value) = value else {
        return (String::new(), false);
    };
    if value_is_mls_envelope(value) {
        if let Some(ctx) = decrypt_ctx
            && let Some(plaintext) = ctx.state_store.private_plaintext_for(
                ctx.realm_id,
                strand_id,
                CALENDAR_LOCATION_PRIVATE_PATH,
            )
            && let Ok(parsed) = serde_json::from_str::<Value>(&plaintext)
        {
            return (calendar_location_plaintext_label(&parsed), false);
        }
        return (String::new(), true);
    }
    (calendar_location_plaintext_label(value), false)
}

fn calendar_location_plaintext_label(value: &Value) -> String {
    if let Some(text) = value.as_str() {
        return text.trim().to_owned();
    }
    let Some(object) = value.as_object() else {
        return String::new();
    };
    ["title", "address", "uri", "geo_uri"]
        .iter()
        .find_map(|key| object.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_default()
        .to_owned()
}

fn validate_calendar_event_value(value: &Value) -> Result<(), String> {
    arkret_sdk::ProtocolSchemaRegistry::default()
        .validate_value(arkret_sdk::SchemaId::CALENDAR_EVENT_V1, value)
        .map_err(|err| format!("calendar schedule does not match schema: {err}"))
}

/// Card-level RSVP display state.
///
/// Built from the shared SDK projection so the client classifies the
/// deterministic winner exactly like the server and conformance runner.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CalendarRsvpDisplay {
    /// The signed-in actor's effective answer, if it has one.
    pub(crate) own_status: Option<String>,
    /// A significant schedule field moved since the actor answered.
    pub(crate) own_needs_reconfirmation: bool,
    /// Aggregate of every responder's effective answer.
    pub(crate) accepted: usize,
    pub(crate) declined: usize,
    pub(crate) tentative: usize,
    /// Winners that exist but do not count: orphaned by an identity-affecting
    /// edit, unreadable, or resting on an unknown schedule basis.
    pub(crate) excluded: usize,
}

impl CalendarRsvpDisplay {
    pub(crate) fn has_any(&self) -> bool {
        self.own_status.is_some()
            || self.accepted + self.declined + self.tentative + self.excluded > 0
    }
}

/// Folds the projected RSVP cells into the card display model.
///
/// `occurrence` is the instance the card is showing, or `None` for the series.
/// Instance answers override the series fallback and the two are never unioned.
#[cfg(test)]
pub(crate) fn calendar_rsvp_display(
    cells: &[crate::state::projection_views::RsvpCellProjectionView],
    schedule_revision_basis: &[String],
    occurrence: Option<&str>,
    self_actor_id: &str,
) -> CalendarRsvpDisplay {
    calendar_rsvp_display_with_decrypt(
        cells,
        schedule_revision_basis,
        occurrence,
        self_actor_id,
        None,
        "",
    )
}

pub(crate) fn calendar_rsvp_display_with_decrypt(
    cells: &[crate::state::projection_views::RsvpCellProjectionView],
    schedule_revision_basis: &[String],
    occurrence: Option<&str>,
    self_actor_id: &str,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    strand_id: &str,
) -> CalendarRsvpDisplay {
    let mut display = CalendarRsvpDisplay::default();
    let Some(schedule_source) = schedule_revision_basis
        .iter()
        .filter_map(|value| arkret_sdk::Hash::new(value.clone()).ok())
        .next()
    else {
        display.excluded = cells.iter().filter(|cell| cell.winner.is_some()).count();
        return display;
    };
    let schedule =
        arkret_sdk::CalendarScheduleProjection::from_winner(schedule_source, Some(Vec::new()));
    let mut by_actor: std::collections::BTreeMap<String, arkret_sdk::CalendarRsvpProjection> =
        std::collections::BTreeMap::new();
    for cell in cells {
        let is_instance = cell.occurrence.is_some();
        // A cell for another instance says nothing about this one.
        if is_instance && cell.occurrence.as_deref() != occurrence {
            continue;
        }
        let entry = by_actor.entry(cell.actor_id.clone()).or_insert_with(|| {
            arkret_sdk::CalendarRsvpProjection {
                instance_winner: None,
                series_winner: None,
            }
        });
        let Some(winner) = &cell.winner else {
            continue;
        };
        let Some(classified) = classify_rsvp_winner(
            winner,
            &schedule,
            cell.occurrence.as_deref(),
            decrypt_ctx,
            strand_id,
            decrypt_ctx.and_then(|ctx| decrypt_rsvp_winner(ctx, strand_id, cell, winner)),
        ) else {
            continue;
        };
        if is_instance {
            entry.instance_winner = Some(classified);
        } else {
            entry.series_winner = Some(classified);
        }
    }

    for (actor_id, projection) in &by_actor {
        display.excluded += projection.excluded_winners().len();
        let needs_reconfirmation = projection.effective_winner().is_some_and(|winner| {
            winner.basis_class == arkret_sdk::RsvpBasisClass::EffectiveNeedsReconfirmation
        });
        let status = projection
            .effective_response()
            .map(|response| rsvp_status_text(response.status));
        let actor_principal_id = serde_json::from_str::<arkret_sdk::ActorId>(actor_id)
            .ok()
            .map(|actor| crate::models::actor_presentation_id(&actor))
            .unwrap_or_else(|| actor_id.trim().to_owned());
        if actor_principal_id == self_actor_id.trim() {
            display.own_status = status.clone();
            display.own_needs_reconfirmation = needs_reconfirmation;
        }
        match status.as_deref() {
            Some("accepted") => display.accepted += 1,
            Some("declined") => display.declined += 1,
            Some("tentative") => display.tentative += 1,
            _ => {}
        }
    }
    display
}

fn classify_rsvp_winner(
    winner: &crate::state::projection_views::RsvpWinnerProjectionView,
    schedule: &arkret_sdk::CalendarScheduleProjection,
    occurrence: Option<&str>,
    decrypt_ctx: Option<&MlsDecryptCtx<'_>>,
    strand_id: &str,
    decrypted_response: Option<arkret_sdk::RsvpResponse>,
) -> Option<arkret_sdk::CalendarRsvpWinner> {
    let source_event_digest = arkret_sdk::Hash::new(winner.source_event_digest.clone()).ok()?;
    let entry = serde_json::from_value::<arkret_sdk::RsvpEntry>(winner.entry.clone()).ok()?;
    // The plaintext branch is readable directly; an encrypted branch this
    // device cannot open is listed without fabricating a status.
    let (response, response_class) = match (&entry.response, &entry.encrypted_response) {
        (Some(response), None) => (
            Some(response.clone()),
            arkret_sdk::RsvpResponseClass::Resolved,
        ),
        (None, Some(_)) => match decrypted_response {
            Some(response) => (Some(response), arkret_sdk::RsvpResponseClass::Resolved),
            None => (None, arkret_sdk::RsvpResponseClass::EncryptedUnresolved),
        },
        _ => (None, arkret_sdk::RsvpResponseClass::ResponseInvalid),
    };
    let basis_class = if let Some(ctx) = decrypt_ctx {
        let current =
            authenticated_schedule_source(ctx, strand_id, &schedule.schedule_revision_source);
        let basis = entry
            .schedule_basis_refs
            .as_slice()
            .first()
            .and_then(|source| {
                authenticated_schedule_source(ctx, strand_id, &source.event_digest())
            });
        match (current, basis) {
            (Some(current), Some(basis)) if entry.schedule_basis_refs.len() == 1 => {
                let mut known = vec![schedule.schedule_revision_source.clone()];
                known.extend(
                    entry
                        .schedule_basis_refs
                        .iter()
                        .map(|source| source.event_digest()),
                );
                arkret_sdk::CalendarRsvpWinner::classify_for_schedule(
                    &entry.schedule_basis_refs,
                    &known,
                    occurrence,
                    &basis,
                    &current,
                )
            }
            _ => arkret_sdk::RsvpBasisClass::UnresolvedBasis,
        }
    } else {
        arkret_sdk::CalendarRsvpWinner::classify_basis(
            &entry.schedule_basis_refs,
            std::slice::from_ref(&schedule.schedule_revision_source),
            occurrence.is_some(),
            false,
            false,
        )
    };
    Some(arkret_sdk::CalendarRsvpWinner {
        source_event_digest,
        schedule_basis_refs: entry.schedule_basis_refs,
        response,
        basis_class,
        response_class,
    })
}

/// Read a complete schedule only from its accepted, authenticated original.
/// An absent historical plaintext cannot establish an unchanged instance.
fn authenticated_schedule_source(
    ctx: &MlsDecryptCtx<'_>,
    strand_id: &str,
    source: &arkret_sdk::Hash,
) -> Option<arkret_sdk::CalendarEventFields> {
    let (account, device) = ctx.identity?;
    let device = arkret_sdk::DeviceId::new(device).ok()?;
    let event = ctx
        .state_store
        .encrypted_originals_for(ctx.realm_id)
        .into_iter()
        .find(|event| event.event_id.event_digest() == *source)?;
    if event
        .realm_id()
        .is_none_or(|id| id.as_str() != ctx.realm_id)
    {
        return None;
    }
    let original = serde_json::to_value(&event).ok()?;
    crate::views::chat::verified_chat_sender_domain_for_realm(
        ctx.realm_id,
        &original,
        Some(ctx.state_store),
        Some((account, account.principal_id.as_str(), &device)),
    )?;
    use arkret_sdk::EventPayloadExt as _;
    let (metadata, encrypted, calendar) = match event.kind {
        arkret_sdk::EventKind::StrandCreate => {
            if arkret_sdk::StrandId::from_event_id(&event.event_id).as_str() != strand_id {
                return None;
            }
            let object = event.as_strand_create().ok()?.object;
            (object.metadata, object.encrypted_metadata, None)
        }
        arkret_sdk::EventKind::StrandUpdate => {
            let payload = event.as_strand_update().ok()?;
            if payload.strand_id.as_str() != strand_id {
                return None;
            }
            (
                schedule_patch_set(&payload.patch, "metadata"),
                schedule_patch_set(&payload.patch, "encrypted_metadata"),
                schedule_patch_set(&payload.patch, "metadata.fields.calendar"),
            )
        }
        _ => return None,
    };
    let mut schedule: arkret_sdk::CalendarEventFields = if let Some(calendar) = calendar {
        calendar
    } else {
        let metadata: arkret_sdk::StrandMetadata = match (metadata, encrypted) {
            (Some(metadata), None) => metadata,
            (None, Some(envelope)) => {
                let secure = crate::secure_key_store::default_secure_key_store("inkson");
                let opened = crate::identity::metadata::read_metadata_with_secure_store(
                    ctx.state_store,
                    ctx.realm_id,
                    strand_id,
                    &envelope,
                    account,
                    &device,
                    secure.as_ref(),
                )
                .ok()?;
                serde_json::from_value(opened).ok()?
            }
            _ => return None,
        };
        serde_json::from_value(metadata.fields.get("calendar")?.clone()).ok()?
    };
    open_schedule_location(
        ctx,
        &original,
        strand_id,
        "metadata.fields.calendar.location",
        &mut schedule.location,
    )?;
    for (index, occurrence) in schedule
        .occurrence_overrides
        .iter_mut()
        .flatten()
        .enumerate()
    {
        open_schedule_location(
            ctx,
            &original,
            strand_id,
            &format!("metadata.fields.calendar.occurrence_overrides.{index}.location"),
            &mut occurrence.location,
        )?;
    }
    schedule.validate().ok()?;
    schedule.validate_original_override_keys().ok()?;
    Some(schedule)
}

fn open_schedule_location(
    ctx: &MlsDecryptCtx<'_>,
    original: &Value,
    strand_id: &str,
    path: &str,
    location: &mut Option<arkret_sdk::CalendarEventLocation>,
) -> Option<()> {
    if let Some(arkret_sdk::CalendarEventLocation::Encrypted(envelope)) = location {
        let raw = serde_json::to_value(envelope).ok()?;
        let plaintext = private_strand_event_field_value(ctx, original, strand_id, path, &raw)?;
        let decoded: arkret_sdk::CalendarLocation = serde_json::from_value(plaintext).ok()?;
        decoded.validate().ok()?;
        *location = Some(arkret_sdk::CalendarEventLocation::Plaintext(decoded));
    }
    Some(())
}

fn schedule_patch_set<T: serde::de::DeserializeOwned>(
    patch: &arkret_sdk::Patch,
    path: &str,
) -> Option<T> {
    let (_, op) = patch
        .iter()
        .find(|(candidate, _)| candidate.as_str() == path)?;
    match op {
        arkret_wire::patch::PatchOp::Explicit {
            op: arkret_wire::patch::PatchOpKind::Set,
            value: Some(value),
        } => serde_json::from_value(value.clone()).ok(),
        _ => None,
    }
}

fn decrypt_rsvp_winner(
    ctx: &MlsDecryptCtx<'_>,
    strand_id: &str,
    cell: &crate::state::projection_views::RsvpCellProjectionView,
    winner: &crate::state::projection_views::RsvpWinnerProjectionView,
) -> Option<arkret_sdk::RsvpResponse> {
    let secure = crate::secure_key_store::default_secure_key_store("inkson");
    decrypt_rsvp_winner_with_secure_store(ctx, strand_id, cell, winner, secure.as_ref())
}

pub(crate) fn decrypt_rsvp_winner_with_secure_store(
    ctx: &MlsDecryptCtx<'_>,
    strand_id: &str,
    cell: &crate::state::projection_views::RsvpCellProjectionView,
    winner: &crate::state::projection_views::RsvpWinnerProjectionView,
    secure: &dyn crate::secure_key_store::SecureKeyStore,
) -> Option<arkret_sdk::RsvpResponse> {
    let (authority, device_id) = ctx.identity?;
    let device_id = arkret_sdk::DeviceId::new(device_id.to_owned()).ok()?;
    let current = ctx.state_store.current_product_view()?;
    if current.realm_id != ctx.realm_id {
        return None;
    }
    let strand = arkret_sdk::StrandId::new(strand_id.to_owned()).ok()?;
    let strand_value = current.entries.iter().find_map(|row| match row {
        arkret_wire::CurrentState::Value {
            selector:
                arkret_wire::CurrentSelector::Strand {
                    strand_id: selected,
                },
            value,
            ..
        } if selected == &strand => Some(value),
        _ => None,
    })?;
    let current_strand: arkret_models_collaboration::objects::strand::Strand =
        serde_json::from_value(strand_value.clone()).ok()?;
    if current_strand.id.as_ref() != Some(&strand)
        || current_strand.realm_id.as_str() != ctx.realm_id
    {
        return None;
    }
    let original_id = arkret_sdk::EventId::new(winner.source_event_id.clone()).ok()?;
    // A projected winner can outlive the bounded raw-operation tail. Its exact
    // accepted original remains in the protected, account-scoped local cache.
    let event_value = ctx
        .state_store
        .encrypted_original(ctx.realm_id, &original_id)
        .and_then(|event| serde_json::to_value(event).ok())
        .or_else(|| {
            ctx.state_store
                .load()
                .raw_operations
                .into_iter()
                .filter(|record| record.realm_id.as_deref() == Some(ctx.realm_id))
                .find_map(|record| {
                    record
                        .payload
                        .get("event")
                        .filter(|event| {
                            event.get("event_id").and_then(Value::as_str)
                                == Some(original_id.as_str())
                        })
                        .cloned()
                })
        })?;
    let event_value = &event_value;
    let event: arkret_sdk::Event = serde_json::from_value(event_value.clone()).ok()?;
    let scope = arkret_sdk::ScopeRef::Realm {
        realm_id: arkret_sdk::RealmId::new(ctx.realm_id.to_owned()).ok()?,
    };
    let cell_actor = serde_json::from_str::<arkret_sdk::ActorId>(&cell.actor_id)
        .ok()
        .map(|actor| crate::models::actor_presentation_id(&actor))
        .unwrap_or_else(|| cell.actor_id.clone());
    let occurrence = match event.payload.get("occurrence") {
        Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.as_str()),
        _ => return None,
    };
    if event.kind != arkret_sdk::EventKind::RsvpSet
        || event
            .realm_id()
            .is_none_or(|id| id.as_str() != ctx.realm_id)
        || event.scope_ref != scope
        || event.event_id.as_str() != winner.source_event_id
        || event.event_id.event_digest().as_str() != winner.source_event_digest
        || event.actor_id.signing_principal_id().map(|id| id.as_str()) != Some(cell_actor.as_str())
        || event.payload.get("event_strand_id")?.as_str()? != strand_id
        || occurrence != cell.occurrence.as_deref()
        || event.payload.get("entry")? != &winner.entry
    {
        return None;
    }
    let sender = crate::views::chat::verified_chat_sender_domain_for_realm(
        ctx.realm_id,
        event_value,
        Some(ctx.state_store),
        Some((authority, authority.principal_id.as_str(), &device_id)),
    )?;
    let ciphertext = winner.entry.get("encrypted_response")?;
    let plaintext =
        crate::state::projection::try_local_mls_decrypt_from_verified_original_with_secure_store(
            ctx.state_store,
            ctx.realm_id,
            authority,
            &device_id,
            ciphertext,
            &event,
            &sender,
            secure,
        )?;
    let response: arkret_sdk::RsvpResponse = serde_json::from_slice(&plaintext).ok()?;
    response.validate().ok()?;
    Some(response)
}

fn rsvp_status_text(status: arkret_sdk::RsvpStatus) -> String {
    match status {
        arkret_sdk::RsvpStatus::Accepted => "accepted",
        arkret_sdk::RsvpStatus::Declined => "declined",
        arkret_sdk::RsvpStatus::Tentative => "tentative",
    }
    .to_owned()
}
