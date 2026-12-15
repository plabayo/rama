#![allow(dead_code)]

use rama_utils::str::{
    any_contains_ignore_ascii_case, any_submatch_ignore_ascii_case, arcstr::ArcStr,
    contains_ignore_ascii_case, submatch_ignore_ascii_case,
};

use super::{
    DeviceKind, PlatformKind, UserAgent, UserAgentKind,
    info::{PlatformLike, UserAgentData, UserAgentInfo},
};

/// Maximum length of a User Agent string that we take into consideration.
/// This is significantly longer then expected in the wild where at most we observed around 300 characters.
const MAX_UA_LENGTH: usize = 512;

// Recognize short class labels once. Keep product headers on the normal
// parser and avoid allocating parse errors for words we don't recognize.
fn selector(ua: &str) -> Option<UserAgentData> {
    let mut kind = None;
    let mut platform = None;
    let mut device = None;
    for word in ua.split_ascii_whitespace() {
        if let Some(os) = PlatformKind::label(word) {
            if platform.replace(os).is_some() {
                return None;
            }
        } else if word.eq_ignore_ascii_case("mobile") {
            device = Some(DeviceKind::Mobile);
        } else if word.eq_ignore_ascii_case("desktop") {
            device = Some(DeviceKind::Desktop);
        } else if kind.is_some() {
            return None;
        } else if word.eq_ignore_ascii_case("chrome") {
            kind = Some(UserAgentKind::Chromium);
        } else {
            kind = Some(UserAgentKind::label(word)?);
        }
    }
    match kind {
        Some(kind) => Some(UserAgentData::Standard {
            info: UserAgentInfo {
                kind,
                version: None,
            },
            platform_like: platform
                .map(PlatformLike::Platform)
                .or_else(|| device.map(PlatformLike::Device)),
            selector: true,
        }),
        None => platform
            .map(UserAgentData::Platform)
            .or_else(|| device.map(UserAgentData::Device)),
    }
}

/// parse the http user agent string and return a [`UserAgent`] info,
/// containing the parsed information or fallback to defaults in case of a parse failure.
///
/// # Remarks
///
/// NOTE that this function does not aim to be:
///
/// - super accurate: it aims to be fast and good for the popular cases;
/// - complete: we do not care about all the possible user agents out there, only the popular ones.
///
/// That said. Do open a ticket if you find bugs or think something is missing.
pub(crate) fn parse_http_user_agent_header(header: impl Into<ArcStr>) -> UserAgent {
    let header = header.into();
    let data = match header.get(..header.len().min(MAX_UA_LENGTH)) {
        Some(ua) => classify(ua),
        None => UserAgentData::Unknown,
    };
    UserAgent {
        header,
        data,
        http_agent_overwrite: None,
        tls_agent_overwrite: None,
    }
}

fn classify(ua: &str) -> UserAgentData {
    if ua.len() <= 32
        && !ua.as_bytes().contains(&b'/')
        && let Some(data) = selector(ua)
    {
        return data;
    }

    // OkHttp's default product is the entire header, with no platform
    // comment to search. Custom headers still use the full classifier.
    if let Some(version) = ua.strip_prefix("okhttp/")
        && version
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_digit() || *b == b'.')
    {
        let version = version.split('.').next().and_then(|v| v.parse().ok());
        return UserAgentData::Standard {
            info: UserAgentInfo {
                kind: UserAgentKind::OkHttp,
                version,
            },
            platform_like: None,
            selector: false,
        };
    }

    let dalvik = ua
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("Dalvik/"));
    let (kind, kind_version, maybe_platform) = if dalvik {
        // Device names such as Chromebook can contain browser tokens.
        (
            Some(UserAgentKind::Dalvik),
            parse_ua_version_firefox_and_chromium(ua),
            None,
        )
    } else if let Some(loc) = contains_ignore_ascii_case(ua, "Firefox") {
        let kind = UserAgentKind::Firefox;
        let kind_version = parse_ua_version_firefox_and_chromium(&ua[loc..]);
        (Some(kind), kind_version, None)
    } else if let Some(loc) = contains_ignore_ascii_case(ua, "Chrom") {
        let kind = UserAgentKind::Chromium;
        let kind_version = parse_ua_version_firefox_and_chromium(&ua[loc..]);
        (Some(kind), kind_version, None)
    } else if contains_ignore_ascii_case(ua, "Safari").is_some() {
        if let Some(firefox_loc) = contains_ignore_ascii_case(ua, "FxiOS") {
            let kind = UserAgentKind::Firefox;
            let kind_version = parse_ua_version_firefox_and_chromium(&ua[firefox_loc..]);
            (Some(kind), kind_version, Some(PlatformKind::IOS))
        } else if let Some(chrome_loc) = contains_ignore_ascii_case(ua, "CriOS") {
            let kind = UserAgentKind::Chromium;
            let kind_version = parse_ua_version_firefox_and_chromium(&ua[chrome_loc..]);
            (Some(kind), kind_version, Some(PlatformKind::IOS))
        } else if let Some(chromium_loc) = any_contains_ignore_ascii_case(ua, ["Opera"]) {
            let kind = UserAgentKind::Chromium;
            let kind_version = parse_ua_version_firefox_and_chromium(&ua[chromium_loc..]);
            (Some(kind), kind_version, None)
        } else {
            let kind = UserAgentKind::Safari;
            let kind_version = parse_ua_version_safari(ua);
            (Some(kind), kind_version, None)
        }
    } else if let Some((kind, major)) = app_product(ua) {
        (Some(kind), major, None)
    } else {
        (None, None, None)
    };

    // Native product names are arbitrary (e.g. "Kiosk" contains "ios").
    // Only the comment carries platform hints. Bare username selectors
    // such as "UrlSession Mobile" still use the full label.
    let ua = match kind {
        Some(
            UserAgentKind::Dalvik
            | UserAgentKind::OkHttp
            | UserAgentKind::Cronet
            | UserAgentKind::UrlSession
            | UserAgentKind::Alamofire,
        ) if ua.contains('/') => ua
            .split_once('(')
            .and_then(|(_, tail)| tail.split_once(')'))
            .map_or("", |(comment, _)| comment),
        _ => ua,
    };

    let (maybe_platform, maybe_device) = match maybe_platform {
        Some(platform) => (Some(platform), None),
        None => {
            if submatch_ignore_ascii_case(ua, "Windows") {
                if submatch_ignore_ascii_case(ua, "X11") {
                    (None, Some(DeviceKind::Mobile))
                } else {
                    (Some(PlatformKind::Windows), None)
                }
            } else if submatch_ignore_ascii_case(ua, "Android") {
                if submatch_ignore_ascii_case(ua, "iOS") {
                    (Some(PlatformKind::IOS), None)
                } else {
                    (Some(PlatformKind::Android), None)
                }
            } else if submatch_ignore_ascii_case(ua, "Linux") {
                if any_submatch_ignore_ascii_case(ua, ["Mobile", "UCW"]) {
                    (Some(PlatformKind::Android), None)
                } else {
                    (Some(PlatformKind::Linux), None)
                }
            } else if any_submatch_ignore_ascii_case(ua, ["iOS", "iPad", "iPod", "iPhone"]) {
                (Some(PlatformKind::IOS), None)
            } else if submatch_ignore_ascii_case(ua, "Mac") {
                (Some(PlatformKind::MacOS), None)
            } else if submatch_ignore_ascii_case(ua, "Darwin") {
                if submatch_ignore_ascii_case(ua, "86") {
                    (Some(PlatformKind::MacOS), None)
                } else {
                    (Some(PlatformKind::IOS), None)
                }
            } else if any_submatch_ignore_ascii_case(ua, ["Mobile", "Phone", "Tablet", "Zune"]) {
                (None, Some(DeviceKind::Mobile))
            } else if submatch_ignore_ascii_case(ua, "Desktop") {
                (None, Some(DeviceKind::Desktop))
            } else {
                (None, None)
            }
        }
    };

    match kind {
        Some(kind) => UserAgentData::Standard {
            info: UserAgentInfo {
                kind,
                version: kind_version,
            },
            selector: false,
            platform_like: maybe_platform
                .map(PlatformLike::Platform)
                .or_else(|| maybe_device.map(PlatformLike::Device)),
        },
        None => maybe_platform
            .map(UserAgentData::Platform)
            .or_else(|| maybe_device.map(UserAgentData::Device))
            .unwrap_or(UserAgentData::Unknown),
    }
}

fn parse_ua_version_firefox_and_chromium(ua: &str) -> Option<usize> {
    ua.find('/').and_then(|i| {
        let start = i + 1;
        let end = ua[start..]
            .find(['.', ' '])
            .map(|i| start + i)
            .unwrap_or(ua.len());
        ua[start..end].parse().ok()
    })
}

fn parse_ua_version_safari(ua: &str) -> Option<usize> {
    ua.find("Version/").and_then(|i| {
        let start = i + 8;
        let mut parts = ua[start..].split(['.', ' ']);
        let major: usize = parts.next()?.parse().ok()?;
        let minor: usize = parts
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or_default();
        Some(major.saturating_mul(100).saturating_add(minor))
    })
}

// Native defaults put the library first (Dalvik, OkHttp), last (Alamofire,
// Cronet), or just before Darwin (CFNetwork). Allow one trailing architecture
// token. A canonical client name also serves as a username selector.
fn app_product(ua: &str) -> Option<(UserAgentKind, Option<usize>)> {
    let mut tokens = ua.split_ascii_whitespace();
    let first = tokens.next()?;
    let product = |token: &str| {
        let (name, version) = token.split_once('/').unwrap_or((token, ""));
        let kind = if name.eq_ignore_ascii_case("okhttp") {
            UserAgentKind::OkHttp
        } else if name.eq_ignore_ascii_case("Dalvik") {
            UserAgentKind::Dalvik
        } else if name.eq_ignore_ascii_case("Cronet") {
            UserAgentKind::Cronet
        } else if name.eq_ignore_ascii_case("Alamofire") {
            UserAgentKind::Alamofire
        } else if name.eq_ignore_ascii_case("CFNetwork") || name.eq_ignore_ascii_case("UrlSession")
        {
            UserAgentKind::UrlSession
        } else {
            return None;
        };
        Some((kind, version.split('.').next()?.parse().ok()))
    };
    product(first).or_else(|| {
        tokens
            .rev()
            .take(3)
            .filter(|token| token.contains('/'))
            .find_map(product)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_parse_ua_version_safari() {
        for (test_case, expected_version) in [
            ("Version/14.0.1", Some(1400)),
            ("Version/14.0", Some(1400)),
            ("Version/14.3", Some(1403)),
            ("Version/14.3 ", Some(1403)),
            ("Version/14.3 foo", Some(1403)),
            ("Version/14", Some(1400)),
            ("Version/14 ", Some(1400)),
            ("Version/14 foo", Some(1400)),
            ("Version/14.", Some(1400)),
            ("Version/14.0.", Some(1400)),
            ("Version/14.3.", Some(1403)),
            ("Version/14.0.1.", Some(1400)),
            ("Version/99.99", Some(9999)),
            ("Version/99.99.", Some(9999)),
            ("Version/99.99.99", Some(9999)),
            ("Version/99.99.99.99", Some(9999)),
        ] {
            assert_eq!(
                super::parse_ua_version_safari(test_case),
                expected_version,
                "test_case: '{test_case}'",
            );
            assert_eq!(
                super::parse_ua_version_safari(format!("foo {test_case}").as_str()),
                expected_version,
                "[prefixed] test_case: '{test_case}'",
            );
            assert_eq!(
                super::parse_ua_version_safari(format!("{test_case} bar").as_str()),
                expected_version,
                "[postfixed] test_case: '{test_case}'",
            );
        }
    }

    #[test]
    fn test_parse_ua_version_firefox_and_chromium() {
        for (test_case, expected_version) in [
            ("/14.0.1", Some(14)),
            ("/14.0", Some(14)),
            ("/14.3", Some(14)),
            ("/14.3 ", Some(14)),
            ("/14.3 foo", Some(14)),
            ("/14", Some(14)),
            ("/14 ", Some(14)),
            ("Version/14 ", Some(14)),
            ("/14 foo", Some(14)),
            ("/14.", Some(14)),
            ("/14.0.", Some(14)),
            ("/14.3.", Some(14)),
            ("/14.0.1.", Some(14)),
            ("/99.99", Some(99)),
            ("/99.99.", Some(99)),
            ("/99.99.99", Some(99)),
            ("/99.99.99.99", Some(99)),
        ] {
            assert_eq!(
                super::parse_ua_version_firefox_and_chromium(test_case),
                expected_version,
                "test_case: '{test_case}'",
            );
            assert_eq!(
                super::parse_ua_version_firefox_and_chromium(format!("foo {test_case}").as_str()),
                expected_version,
                "[prefixed] test_case: '{test_case}'",
            );
            assert_eq!(
                super::parse_ua_version_firefox_and_chromium(format!("{test_case} bar").as_str()),
                expected_version,
                "[postfixed] test_case: '{test_case}'",
            );
        }
    }
}
