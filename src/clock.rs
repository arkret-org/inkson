use arkret_canonical::Timestamp;
use garth::HostClock as _;

/// The host wall clock. Both targets go through garth's `HostClock`
/// abstraction: on wasm Jiff reads the browser clock, so
/// there is no second client-side clock implementation to keep in step.
pub(crate) fn now_utc() -> Timestamp {
    garth::SystemClock.now()
}

pub(crate) fn now_unix_ms() -> u64 {
    now_utc().as_millisecond().max(0) as u64
}

pub(crate) fn now_utc_canonical() -> Timestamp {
    arkret_sdk::canonical::normalize_timestamp_canonical(now_utc())
}

pub(crate) fn now_timestamp() -> String {
    arkret_sdk::canonical::format_timestamp_canonical(now_utc())
}

/// Canonical Event/proof timestamp with exactly three UTC millisecond digits.
pub(crate) fn now_utc_millis() -> Timestamp {
    arkret_sdk::canonical::normalize_timestamp_canonical(now_utc())
}

/// Canonical Arkret timestamp `minutes` into the future. Used to
/// stamp `DeviceMessageEnvelope.expires_at`, which `device-lifecycle.md` §7
/// makes a required to-device queue field (default cap 24h; verification and
/// secret-share flows use much shorter windows).
pub(crate) fn timestamp_in(minutes: i64) -> String {
    arkret_sdk::canonical::format_timestamp_canonical(
        now_utc() + jiff::SignedDuration::from_mins(minutes),
    )
}

/// Convert an HTML `datetime-local` input value (`YYYY-MM-DDTHH:MM[:SS]`,
/// interpreted in the device-local timezone) into the canonical UTC
/// timestamp the spec schemas require.
pub(crate) fn local_datetime_input_to_canonical(input: &str) -> anyhow::Result<String> {
    let trimmed = input.trim();
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::parse(trimmed);
        if !ms.is_finite() {
            anyhow::bail!("datetime-local value `{trimmed}` is not parseable");
        }
        let instant = arkret_canonical::Timestamp::from_millisecond(ms as i64)
            .ok()
            .ok_or_else(|| anyhow::anyhow!("datetime-local value `{trimmed}` is out of range"))?;
        Ok(arkret_sdk::canonical::format_timestamp_canonical(instant))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let naive = jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", trimmed)
            .or_else(|_| jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M", trimmed))
            .map_err(|error| anyhow::anyhow!("datetime-local value `{trimmed}`: {error}"))?;
        let timezone = jiff::tz::TimeZone::system();
        let local = timezone.to_ambiguous_timestamp(naive);
        if matches!(local.offset(), jiff::tz::AmbiguousOffset::Gap { .. }) {
            anyhow::bail!("datetime-local value `{trimmed}` does not exist locally");
        }
        Ok(arkret_sdk::canonical::format_timestamp_canonical(
            Timestamp::from_jiff(local.earlier()?),
        ))
    }
}

/// Render a canonical UTC timestamp as a `datetime-local` input value in the
/// device-local timezone (edit-form prefill).
pub(crate) fn canonical_to_local_datetime_input(canonical: &str) -> anyhow::Result<String> {
    let instant = canonical
        .trim()
        .parse::<arkret_canonical::Timestamp>()
        .map_err(|error| anyhow::anyhow!("canonical timestamp `{canonical}`: {error}"))?;
    #[cfg(target_arch = "wasm32")]
    {
        let date = js_sys::Date::new(&instant.format_rfc3339(false).into());
        let pad = |value: u32| format!("{value:02}");
        Ok(format!(
            "{}-{}-{}T{}:{}",
            date.get_full_year(),
            pad(date.get_month() + 1),
            pad(date.get_date()),
            pad(date.get_hours()),
            pad(date.get_minutes()),
        ))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Ok(instant
            .to_zoned_datetime(jiff::tz::TimeZone::system())?
            .strftime("%Y-%m-%dT%H:%M")
            .to_string())
    }
}
