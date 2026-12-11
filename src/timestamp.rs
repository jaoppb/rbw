//! Standard-library RFC 3339 helpers (no date/time crate dependency).

use anyhow::Context as _;

/// Format a [`std::time::SystemTime`] as a UTC RFC 3339 timestamp with
/// second precision (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339(time: std::time::SystemTime) -> anyhow::Result<String> {
    let secs = time
        .duration_since(std::time::UNIX_EPOCH)
        .context("system time is before unix epoch")?
        .as_secs();
    let days_since_epoch =
        i64::try_from(secs / 86_400).context("system time out of range")?;
    let day_secs = secs % 86_400;
    let hour = day_secs / 3600;
    let minute = (day_secs % 3600) / 60;
    let second = day_secs % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian, UTC).
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn digits(s: &str, len: usize) -> Option<i64> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

const fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(year) => 29,
        _ => 28,
    }
}

/// Parse an RFC 3339 timestamp (`T` or space separator, optional fractional
/// seconds, `Z` or `±HH:MM` offset) into Unix seconds. Fractional seconds
/// are discarded.
pub fn parse_rfc3339(s: &str) -> anyhow::Result<i64> {
    let bad = || anyhow::anyhow!("invalid RFC 3339 timestamp: {s:?}");
    let s = s.trim();
    if !s.is_ascii() || s.len() < 20 {
        return Err(bad());
    }
    let year = digits(&s[0..4], 4).ok_or_else(bad)?;
    let month = digits(&s[5..7], 2).ok_or_else(bad)?;
    let day = digits(&s[8..10], 2).ok_or_else(bad)?;
    let hour = digits(&s[11..13], 2).ok_or_else(bad)?;
    let minute = digits(&s[14..16], 2).ok_or_else(bad)?;
    let second = digits(&s[17..19], 2).ok_or_else(bad)?;
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(bad());
    }
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(bad());
    }
    let mut rest = &s[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let n = frac.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return Err(bad());
        }
        rest = &frac[n..];
    }
    let offset = if rest.eq_ignore_ascii_case("z") {
        0
    } else {
        let sign = match rest.as_bytes().first() {
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return Err(bad()),
        };
        let rest = &rest[1..];
        if rest.len() != 5 || rest.as_bytes()[2] != b':' {
            return Err(bad());
        }
        let oh = digits(&rest[0..2], 2).ok_or_else(bad)?;
        let om = digits(&rest[3..5], 2).ok_or_else(bad)?;
        if oh > 23 || om > 59 {
            return Err(bad());
        }
        sign * (oh * 3600 + om * 60)
    };

    // days-from-civil (Howard Hinnant), proleptic Gregorian.
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second.min(59) - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_rfc3339() {
        use std::time::{Duration, UNIX_EPOCH};

        assert_eq!(
            format_rfc3339(UNIX_EPOCH).unwrap(),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(951_868_799))
                .unwrap(),
            "2000-02-29T23:59:59Z"
        );
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(1_709_210_096))
                .unwrap(),
            "2024-02-29T12:34:56Z"
        );
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(4_107_542_400))
                .unwrap(),
            "2100-03-01T00:00:00Z"
        );
        assert!(format_rfc3339(UNIX_EPOCH - Duration::from_secs(1)).is_err());
    }

    #[test]
    fn parses_plain_and_fractional_utc() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(
            parse_rfc3339("2024-02-29T12:34:56Z").unwrap(),
            1_709_210_096
        );
        assert_eq!(
            parse_rfc3339("2024-02-29T12:34:56.1234567Z").unwrap(),
            1_709_210_096
        );
        assert_eq!(
            parse_rfc3339("2000-02-29T23:59:59.5Z").unwrap(),
            951_868_799
        );
    }

    #[test]
    fn parses_offsets() {
        assert_eq!(
            parse_rfc3339("2024-02-29T14:34:56+02:00").unwrap(),
            1_709_210_096
        );
        assert_eq!(
            parse_rfc3339("2024-02-29T07:04:56.25-05:30").unwrap(),
            1_709_210_096
        );
        assert_eq!(parse_rfc3339("1969-12-31T23:00:00-01:00").unwrap(), 0);
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "yesterday",
            "2024-02-30T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00+0200",
            "2024-01-01T00:00:00+25:00",
            "2024-1-01T00:00:00Z",
        ] {
            assert!(parse_rfc3339(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn roundtrips_with_formatter() {
        use std::time::{Duration, UNIX_EPOCH};
        for secs in [0_u64, 951_868_799, 1_709_210_096, 4_107_542_400] {
            let s = format_rfc3339(UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap();
            assert_eq!(
                parse_rfc3339(&s).unwrap(),
                i64::try_from(secs).unwrap()
            );
        }
    }
}
