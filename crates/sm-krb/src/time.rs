//! KerberosTime (`GeneralizedTime`, `YYYYMMDDHHMMSSZ`, always UTC) without a `chrono`/`time`
//! dependency. A Unix timestamp is converted to the civil date with Howard Hinnant's algorithm.

use std::time::{SystemTime, UNIX_EPOCH};

/// (year, month 1-12, day 1-31) for a count of days since 1970-01-01 (may be negative).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Format a Unix timestamp (seconds, UTC) as a KerberosTime string.
pub fn kerberos_time(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z")
}

/// The current time as a KerberosTime string.
pub fn now_kerberos_time() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    kerberos_time(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_epochs() {
        assert_eq!(kerberos_time(0), "19700101000000Z");
        assert_eq!(kerberos_time(946_684_800), "20000101000000Z"); // 2000-01-01
        assert_eq!(kerberos_time(1_609_459_200), "20210101000000Z"); // 2021-01-01
        assert_eq!(kerberos_time(1_700_000_000), "20231114221320Z"); // 2023-11-14 22:13:20Z
    }

    #[test]
    fn carries_time_of_day() {
        // 2021-01-01 + 1h2m3s
        assert_eq!(
            kerberos_time(1_609_459_200 + 3600 + 120 + 3),
            "20210101010203Z"
        );
    }

    #[test]
    fn now_is_well_formed() {
        let t = now_kerberos_time();
        assert_eq!(t.len(), 15);
        assert!(t.ends_with('Z'));
        assert!(t[..4].parse::<u32>().unwrap() >= 2026);
    }
}
