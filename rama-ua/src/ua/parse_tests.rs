use crate::{
    DeviceKind, HttpAgent, PlatformKind, TlsAgent, UserAgent, UserAgentInfo, UserAgentKind,
};

#[test]
fn test_parse_desktop_ua() {
    let ua_str = "desktop";
    let mut ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), Some(DeviceKind::Desktop));
    assert!(ua.info().is_none());
    assert_eq!(ua.platform(), None);

    // Http/Tls agents do not have defaults
    assert_eq!(ua.http_agent(), None);
    assert_eq!(ua.tls_agent(), None);

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_too_long_ua() {
    let ua_str = " ".repeat(512) + "desktop";
    let mut ua = UserAgent::new(ua_str.clone());

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), None);
    assert_eq!(ua.info(), None);
    assert_eq!(ua.platform(), None);

    // Http/Tls agents do not have defaults
    assert_eq!(ua.http_agent(), None);
    assert_eq!(ua.tls_agent(), None);

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_windows() {
    let ua_str = "windows";
    let mut ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), Some(DeviceKind::Desktop));
    assert_eq!(ua.info(), None);
    assert_eq!(ua.platform(), Some(PlatformKind::Windows));

    // Http/Tls agents have defaults for platforms
    assert_eq!(ua.http_agent(), None);
    assert_eq!(ua.tls_agent(), None);

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_chrome() {
    let ua_str = "chrome";
    let mut ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), None);
    assert_eq!(
        ua.info(),
        Some(UserAgentInfo {
            kind: UserAgentKind::Chromium,
            version: None,
        })
    );
    assert_eq!(ua.platform(), None);

    // Http/Tls agents can be linked to found UA Info
    assert_eq!(ua.http_agent(), Some(HttpAgent::Chromium));
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Boringssl));

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_windows_chrome() {
    let ua_str = "windows chrome";
    let mut ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), Some(DeviceKind::Desktop));
    assert_eq!(
        ua.info(),
        Some(UserAgentInfo {
            kind: UserAgentKind::Chromium,
            version: None,
        })
    );
    assert_eq!(ua.platform(), Some(PlatformKind::Windows));

    // Http/Tls agents can be linked to found UA Info
    assert_eq!(ua.http_agent(), Some(HttpAgent::Chromium));
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Boringssl));

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_desktop_chrome() {
    let ua_str = "desktop chrome";
    let ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), Some(DeviceKind::Desktop));
    assert_eq!(
        ua.info(),
        Some(UserAgentInfo {
            kind: UserAgentKind::Chromium,
            version: None,
        })
    );
    assert!(ua.platform().is_none());
}

#[test]
fn test_parse_desktop_chrome_set_version() {
    let ua_str = "desktop chrome/124";
    let ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), Some(DeviceKind::Desktop));
    assert_eq!(
        ua.info(),
        Some(UserAgentInfo {
            kind: UserAgentKind::Chromium,
            version: Some(124),
        })
    );
    assert!(ua.platform().is_none());
}

#[test]
fn test_parse_windows_chrome_set_version() {
    let ua_str = "windows chrome/124";
    let mut ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), Some(DeviceKind::Desktop));
    assert_eq!(
        ua.info(),
        Some(UserAgentInfo {
            kind: UserAgentKind::Chromium,
            version: Some(124),
        })
    );
    assert_eq!(ua.platform(), Some(PlatformKind::Windows));

    // Http/Tls agents can be linked to found UA Info
    assert_eq!(ua.http_agent(), Some(HttpAgent::Chromium));
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Boringssl));

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_mobile_ua() {
    for ua_str in &["mobile", "phone", "tablet"] {
        let mut ua = UserAgent::new(*ua_str);

        assert_eq!(ua.header_str(), *ua_str);
        assert_eq!(ua.device(), Some(DeviceKind::Mobile));
        assert_eq!(ua.info(), None);
        assert_eq!(ua.platform(), None);

        // Http/Tls agents do not have defaults
        assert_eq!(ua.http_agent(), None);
        assert_eq!(ua.tls_agent(), None);

        // Overwrite http agent
        ua.set_http_agent(HttpAgent::Firefox);
        assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

        // Overwrite tls agent
        ua.set_tls_agent(TlsAgent::Nss);
        assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
        assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
    }
}

#[test]
fn test_parse_happy_path_unknown_ua() {
    let ua_str = "rama/0.2.0";
    let mut ua = UserAgent::new(ua_str);

    // UA Is always stored as is.
    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), None);

    // No information should be known about the UA.
    assert!(ua.info().is_none());
    assert!(ua.platform().is_none());

    // Http/Tls agents do not have defaults
    assert_eq!(ua.http_agent(), None);
    assert_eq!(ua.tls_agent(), None);

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_happy_path_ua_macos_chrome() {
    let ua_str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
    let mut ua = UserAgent::new(ua_str);

    assert_eq!(ua.header_str(), ua_str);
    assert_eq!(ua.device(), Some(DeviceKind::Desktop));
    assert_eq!(
        ua.info(),
        Some(UserAgentInfo {
            kind: UserAgentKind::Chromium,
            version: Some(124),
        })
    );
    assert_eq!(ua.platform(), Some(PlatformKind::MacOS));

    // Http/Tls agents can be linked to found UA Info
    assert_eq!(ua.http_agent(), Some(HttpAgent::Chromium));
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Boringssl));

    // Overwrite http agent
    ua.set_http_agent(HttpAgent::Firefox);
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));

    // Overwrite tls agent
    ua.set_tls_agent(TlsAgent::Nss);
    assert_eq!(ua.tls_agent(), Some(TlsAgent::Nss));
    assert_eq!(ua.http_agent(), Some(HttpAgent::Firefox));
}

#[test]
fn test_parse_happy_uas() {
    struct TestCase {
        ua: &'static str,
        kind: Option<UserAgentKind>,
        version: Option<usize>,
        platform: Option<PlatformKind>,
    }
    for test_case in &[
        TestCase {
            ua: "Mozilla/5.0 (Windows NT 6.1; WOW64; rv:12.0) Gecko/20100101 Firefox/12.0",
            kind: Some(UserAgentKind::Firefox),
            version: Some(12),
            platform: Some(PlatformKind::Windows),
        },
        TestCase {
            ua: "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; WOW64; Trident/5.0)",
            kind: None,
            version: None,
            platform: Some(PlatformKind::Windows),
        },
        TestCase {
            ua: "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/536.5 (KHTML, like Gecko) Chrome/19.0.1084.52 Safari/536.5",
            kind: Some(UserAgentKind::Chromium),
            version: Some(19),
            platform: Some(PlatformKind::Windows),
        },
        TestCase {
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/51.0.2704.79 Safari/537.36 Edge/14.14393",
            kind: Some(UserAgentKind::Chromium),
            version: Some(51),
            platform: Some(PlatformKind::Windows),
        },
        TestCase {
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:125.0) Gecko/20100101 Firefox/125.",
            kind: Some(UserAgentKind::Firefox),
            version: Some(125),
            platform: Some(PlatformKind::MacOS),
        },
        TestCase {
            ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Safari/537.3",
            kind: Some(UserAgentKind::Chromium),
            version: Some(121),
            platform: Some(PlatformKind::Linux),
        },
        TestCase {
            ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.",
            kind: Some(UserAgentKind::Safari),
            version: Some(1704),
            platform: Some(PlatformKind::IOS),
        },
        TestCase {
            ua: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.3",
            kind: Some(UserAgentKind::Chromium),
            version: Some(124),
            platform: Some(PlatformKind::Android),
        },
        TestCase {
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
            kind: Some(UserAgentKind::Safari),
            version: Some(1704),
            platform: Some(PlatformKind::MacOS),
        },
        TestCase {
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.a.1 Safari/605.1.15",
            kind: Some(UserAgentKind::Safari),
            version: Some(1700),
            platform: Some(PlatformKind::MacOS),
        },
        TestCase {
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
            version: Some(1705),
            kind: Some(UserAgentKind::Safari),
            platform: Some(PlatformKind::MacOS),
        },
        TestCase {
            ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17 Safari/605.1.15",
            kind: Some(UserAgentKind::Safari),
            version: Some(1700),
            platform: Some(PlatformKind::MacOS),
        },
        TestCase {
            ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 OPR/109.0.0.0",
            kind: Some(UserAgentKind::Chromium),
            version: Some(124),
            platform: Some(PlatformKind::Linux),
        },
        TestCase {
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.2478.67",
            kind: Some(UserAgentKind::Chromium),
            version: Some(124),
            platform: Some(PlatformKind::Windows),
        },
    ] {
        let ua = UserAgent::new(test_case.ua);

        assert_eq!(ua.header_str(), test_case.ua);
        assert_eq!(
            ua.info(),
            test_case.kind.map(|kind| UserAgentInfo {
                kind,
                version: test_case.version,
            }),
            "UA = '{}'",
            test_case.ua
        );
        assert_eq!(ua.platform(), test_case.platform, "UA: {}", test_case.ua);
    }
}

#[test]
fn app_products() {
    for (header, kind, major, http) in [
        ("okhttp/4.12.0", UserAgentKind::OkHttp, 4, HttpAgent::OkHttp),
        (
            "Dalvik/2.1.0 (Linux; Android 15)",
            UserAgentKind::Dalvik,
            2,
            HttpAgent::Dalvik,
        ),
        (
            "App/1 CFNetwork/1568.1 Darwin/23.1",
            UserAgentKind::UrlSession,
            1568,
            HttpAgent::UrlSession,
        ),
        (
            "App/1 (iOS 18.0) Alamofire/5.10.2",
            UserAgentKind::Alamofire,
            5,
            HttpAgent::UrlSession,
        ),
        (
            "App/1 (Linux; Android 15) Cronet/119.0",
            UserAgentKind::Cronet,
            119,
            HttpAgent::Cronet,
        ),
    ] {
        let ua = UserAgent::new(header);
        assert_eq!(ua.ua_kind(), Some(kind));
        assert_eq!(ua.ua_version(), Some(major));
        assert_eq!(ua.http_agent(), Some(http));
        assert_eq!(
            ua.tls_agent(),
            (kind == UserAgentKind::Cronet).then_some(TlsAgent::Boringssl)
        );
        assert_eq!(kind.as_str().parse::<UserAgentKind>().unwrap(), kind);
        assert_eq!(http.as_str().parse::<HttpAgent>().unwrap(), http);
    }
    for header in [
        "okhttp/4.12.0",
        "RamaFP/1 CFNetwork/3860.100.1 Darwin/25.5.0",
    ] {
        assert_eq!(UserAgent::new(header).platform(), None);
    }
    let unknown = UserAgent::new("okhttp/unknown");
    assert_eq!(unknown.ua_kind(), Some(UserAgentKind::OkHttp));
    assert_eq!(unknown.ua_version(), None);
    assert_eq!(UserAgent::new("NotOkHttp/1").ua_kind(), None);
    assert_eq!(
        UserAgent::new("Dalvik/2.1.0 (Linux; U; Android 14; Chromebook Build/X)").ua_kind(),
        Some(UserAgentKind::Dalvik)
    );
    let simulator = UserAgent::new("RamaFP/1 CFNetwork/1410.0.3 Darwin/22.6.0 (x86_64)");
    assert_eq!(simulator.ua_kind(), Some(UserAgentKind::UrlSession));
    assert_eq!(simulator.platform(), None);
    for app in [
        "MobileBanking",
        "PhonePe",
        "DesktopSync",
        "Kiosk",
        "Macys",
        "AndroidAuthority",
        "WindowsCentral",
        "LinuxAcademy",
    ] {
        let ua = UserAgent::new(format!("{app}/3 CFNetwork/1568.1 Darwin/23.1.0"));
        assert_eq!(ua.ua_kind(), Some(UserAgentKind::UrlSession));
        assert_eq!(ua.device(), None);
        assert_eq!(ua.platform(), None);
    }
    assert_eq!(UserAgent::new("Kiosk/1 okhttp/4.12.0").platform(), None);
    assert_eq!(
        UserAgent::new("Kiosk/1 (Android 15) Cronet/143.0").platform(),
        Some(PlatformKind::Android)
    );
    assert_eq!(
        UserAgent::new("Macys/1 (iOS 18.6) Alamofire/5.12.2").platform(),
        Some(PlatformKind::IOS)
    );
    assert_eq!(
        UserAgent::new("curl/8.0 okhttp/3.14.9 extra/1 more/2").ua_kind(),
        Some(UserAgentKind::OkHttp)
    );
}

#[test]
fn platform_and_client_selectors() {
    use PlatformKind::{Android, IOS, MacOS, Windows};
    use UserAgentKind::{Alamofire, Chromium, Cronet, Dalvik, OkHttp, Safari, UrlSession};

    for (platform, clients) in [
        (Windows, &[Chromium][..]),
        (MacOS, &[Safari][..]),
        (Android, &[Dalvik, OkHttp, Cronet][..]),
        (IOS, &[UrlSession, Alamofire][..]),
    ] {
        let os = platform.as_str().to_lowercase();
        let ua = UserAgent::new(os.clone());
        assert_eq!(ua.platform(), Some(platform));
        assert_eq!(ua.ua_kind(), None);
        for &client in clients {
            let name = if client == Chromium {
                "chrome"
            } else {
                client.as_str()
            };
            for label in [format!("{os} {name}"), format!("{name} {os}")] {
                let ua = UserAgent::new(label.to_lowercase());
                assert!(ua.is_selector(), "{label}");
                assert_eq!(ua.platform(), Some(platform), "{label}");
                assert_eq!(ua.ua_kind(), Some(client), "{label}");
            }
        }
    }
}

#[test]
fn product_headers_and_app_names_are_not_class_selectors() {
    for ua in [
        "okhttp/unknown",
        "okhttp/5.3.2",
        "Chrome/124",
        "RamaFP/1 CFNetwork/1568 Darwin/23.1",
        "Example Safari",
    ] {
        assert!(!UserAgent::new(ua).is_selector(), "{ua}");
    }
}
