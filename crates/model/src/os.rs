//! End of support of Windows versions, from the operating system name (and
//! the build number, when collected) of a computer object.
//!
//! Dates are the end of Microsoft's (extended) support for the edition
//! family: after it the version gets no security updates, unless the
//! organisation pays for Extended Security Updates. Windows 10 and 11 are
//! serviced per feature update, so their date needs the build number; without
//! one only Windows 10 (whose last update, 22H2, ended on 14 October 2025) has
//! a date. Non-Windows systems and unknown versions have none.

/// `(year, month, day)` support ends for `os` (the `operatingsystem`
/// attribute) and, optionally, `version` (`operatingsystemversion`, such as
/// `10.0 (19045)`).
pub fn os_end_of_support(os: &str, version: Option<&str>) -> Option<(i32, u32, u32)> {
    let os = os.to_ascii_lowercase();
    if !os.contains("windows") {
        return None;
    }
    let build = version.and_then(build_number);
    let has = |s: &str| os.contains(s);
    if has("server") {
        return Some(match () {
            _ if has("2025") => (2034, 10, 10),
            _ if has("2022") => (2031, 10, 14),
            _ if has("2019") => (2029, 1, 9),
            _ if has("2016") => (2027, 1, 12),
            _ if has("2012") => (2023, 10, 10),
            _ if has("2008") => (2020, 1, 14),
            _ if has("2003") => (2015, 7, 14),
            _ if has("2000") => (2010, 7, 13),
            _ => return None,
        });
    }
    if has("windows 11") {
        let ltsc = has("ltsc");
        let enterprise = ltsc || has("enterprise") || has("education");
        return Some(match (build?, enterprise, ltsc) {
            (26100, _, true) => (2029, 10, 9),
            (22000, true, _) => (2024, 10, 8),
            (22000, false, _) => (2023, 10, 10),
            (22621, true, _) => (2025, 10, 14),
            (22621, false, _) => (2024, 10, 8),
            (22631, true, _) => (2026, 11, 10),
            (22631, false, _) => (2025, 11, 11),
            (26100, true, _) => (2027, 10, 12),
            (26100, false, _) => (2026, 10, 13),
            (26200, true, _) => (2028, 10, 10),
            (26200, false, _) => (2027, 10, 12),
            _ => return None,
        });
    }
    if has("windows 10") {
        if has("ltsb") || has("ltsc") {
            if has("iot") {
                return None;
            }
            return Some(match build? {
                10240 => (2025, 10, 14),
                14393 => (2026, 10, 13),
                17763 => (2029, 1, 9),
                19044 => (2027, 1, 12),
                _ => return None,
            });
        }
        // 22H2, the last feature update, ended on this date; earlier ones before it.
        return Some((2025, 10, 14));
    }
    Some(match () {
        _ if has("windows 8.1") => (2023, 1, 10),
        _ if has("windows 8") => (2016, 1, 12),
        _ if has("standard 7") || has("embedded 7") => (2020, 10, 13),
        _ if has("windows 7") => (2020, 1, 14),
        _ if has("vista") => (2017, 4, 11),
        _ if has("xp") => (2014, 4, 8),
        _ if has("2000") => (2010, 7, 13),
        _ => return None,
    })
}

/// Unix time (seconds, UTC midnight) of [`os_end_of_support`].
pub fn os_end_of_support_epoch(os: &str, version: Option<&str>) -> Option<i64> {
    os_end_of_support(os, version).map(|(y, m, d)| days_from_civil(y, m, d) * 86_400)
}

/// The build in `10.0 (19045)`, `10.0.19045`, `10.0.19045.3803` or `19045`:
/// the first number of four or more digits (version numbers are smaller, the
/// revision comes after the build).
fn build_number(v: &str) -> Option<u32> {
    let v = v.trim();
    let inner = match (v.find('('), v.find(')')) {
        (Some(a), Some(b)) if b > a => &v[a + 1..b],
        _ => v,
    };
    inner.split('.').filter_map(|p| p.trim().parse().ok()).find(|&b| b >= 1000)
}

/// Days since 1970-01-01 (proleptic Gregorian), Howard Hinnant's algorithm.
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let (m, d) = (m as i64, d as i64);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(os_end_of_support("Windows 10 Enterprise", None), Some((2025, 10, 14)));
        assert_eq!(os_end_of_support("WINDOWS SERVER 2016 STANDARD", None), Some((2027, 1, 12)));
        assert_eq!(os_end_of_support("Windows Server 2012 R2 Datacenter", None), Some((2023, 10, 10)));
        assert_eq!(os_end_of_support("Windows Server 2008 R2 Enterprise", None), Some((2020, 1, 14)));
        assert_eq!(os_end_of_support("Windows 7 Professional", None), Some((2020, 1, 14)));
        assert_eq!(os_end_of_support("Windows Embedded Standard 7", None), Some((2020, 10, 13)));
        assert_eq!(os_end_of_support("Windows 8.1 Pro", None), Some((2023, 1, 10)));
        assert_eq!(os_end_of_support("Windows XP Professional", None), Some((2014, 4, 8)));
        assert_eq!(os_end_of_support("Windows 11 Enterprise", None), None, "needs the build");
        assert_eq!(os_end_of_support("Windows 11 Enterprise", Some("10.0 (22631)")), Some((2026, 11, 10)));
        assert_eq!(os_end_of_support("Windows 11 Pro", Some("10.0 (22631)")), Some((2025, 11, 11)));
        assert_eq!(os_end_of_support("Windows 11 Enterprise LTSC", Some("10.0.26100")), Some((2029, 10, 9)));
        assert_eq!(os_end_of_support("Windows 10 Enterprise LTSC", Some("10.0 (17763)")), Some((2029, 1, 9)));
        assert_eq!(os_end_of_support("Windows 10 Enterprise LTSC", None), None);
        assert_eq!(os_end_of_support("Windows 11 Pro", Some("10.0 (26200)")), Some((2027, 10, 12)));
        assert_eq!(os_end_of_support("Windows 11 Enterprise", Some("10.0.26200.6584")), Some((2028, 10, 10)));
        for v in ["10.0 (19045)", "10.0.19045", "10.0.19045.3803", "10.0 (19045.3803)", " 19045 ", "19045.3803"] {
            assert_eq!(build_number(v), Some(19045), "{v}");
        }
        assert_eq!(build_number("10.0"), None);
        assert_eq!(os_end_of_support("Ubuntu 22.04", None), None);
        assert_eq!(os_end_of_support("Windows Server 2025 Datacenter", None), Some((2034, 10, 10)));
    }

    #[test]
    fn epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(os_end_of_support_epoch("Windows 10 Pro", None), Some(1_760_400_000));
    }
}
