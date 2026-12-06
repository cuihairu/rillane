// UTC wall-clock formatting (RIL-156): hand-rolled Hinnant civil-from-days —
// the analyzer's dependency tree must stay trivial, and every standalone
// tool owns its own tiny formatter (same discipline as gateway-switcher).

/// Millisecond Unix timestamp → `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC).
pub fn format_ms(wall_ms: u64) -> String {
    let secs = (wall_ms / 1000) as i64;
    let ms = wall_ms % 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        ms
    )
}

/// Nanosecond Unix timestamp → `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC, ms cut).
pub fn format_ns(ns: u128) -> String {
    format_ms((ns / 1_000_000) as u64)
}

/// Hinnant's civil_from_days (public-domain algorithm, days since
/// 1970-01-01 → (year, month, day)).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_formats() {
        assert_eq!(format_ms(0), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn known_instant_formats() {
        // 2026-12-06T00:00:00Z == 1,796,515,200s
        assert_eq!(format_ms(1_796_515_200_000), "2026-12-06T00:00:00.000Z");
        assert_eq!(format_ms(1_796_515_200_123), "2026-12-06T00:00:00.123Z");
    }

    #[test]
    fn ns_input_truncates_to_ms() {
        assert_eq!(
            format_ns(1_796_515_200_123_456_789),
            "2026-12-06T00:00:00.123Z"
        );
    }

    #[test]
    fn leap_day_and_year_bounds() {
        // 2024-02-29T12:00:00Z = 1709208000
        assert_eq!(format_ms(1_709_208_000_000), "2024-02-29T12:00:00.000Z");
        // 2000-03-01T00:00:00Z = 951868800 (post non-leap Feb)
        assert_eq!(format_ms(951_868_800_000), "2000-03-01T00:00:00.000Z");
    }

    #[test]
    fn iso_shape_and_ranges_hold_over_spread() {
        // Spread across 60 years, verify shape and component ranges.
        for days in [0i64, 1, 365, 3660, 8000, 15000, 21900] {
            let (y, m, d) = civil_from_days(days);
            assert!((1..=12).contains(&m));
            assert!((1..=31).contains(&d));
            assert!(y > 1969);
        }
    }
}
