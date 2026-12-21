//! Bind a native probe's build to the observed header before assigning a profile id.
use super::{ProfileKey, Uri};
use rama::utils::{
    byte_set::{set_ascii_alphanum, set_each},
    collections::smallvec::SmallVec,
};
use serde::Deserialize;
use std::sync::LazyLock;

#[derive(Deserialize)]
struct Identity {
    name: String,
    version: String,
    package: String,
    build: String,
    #[serde(deserialize_with = "decimal")]
    version_code: String,
}

fn decimal<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    u32::deserialize(d).map(|code| code.to_string())
}

#[derive(Deserialize)]
struct Manifest {
    primary: Identity,
    calibration: Identity,
}

// A malformed built-in manifest is a build error covered by exact_product_only.
#[allow(clippy::expect_used)]
static PROBES: LazyLock<Manifest> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../identities.json")).expect("mobile build manifest")
});

pub(super) fn is_primary(uri: &Uri) -> bool {
    #[derive(Deserialize)]
    struct Probe<'a> {
        #[serde(rename = "rama-fp-app")]
        package: &'a str,
    }
    uri.query().is_some()
        && uri
            .query_params::<Probe<'_>>()
            .is_ok_and(|probe| probe.package == PROBES.primary.package)
}

impl Identity {
    fn markers(&self) -> [&str; 5] {
        [
            &self.name,
            &self.version,
            &self.package,
            &self.build,
            &self.version_code,
        ]
    }
}

// Bind fields by the build's markers, never by OS, SDK, position or a version
// guessed from a historic User-Agent. A lone package names the product. A lone
// build or version code is its version. Additional fields keep their own names.
fn layout(ua: &str, probes: &Manifest) -> Result<Option<String>, ()> {
    const TOKEN: [bool; 256] = set_each(set_ascii_alphanum([false; 256]), b".-_+");
    if probes.calibration.markers().iter().any(|m| ua.contains(m)) || ua.contains(['{', '}']) {
        return Err(());
    }
    let mut found = SmallVec::<[(usize, usize, usize); 5]>::new();
    let mut present = [false; 5];
    for (field, marker) in probes.primary.markers().into_iter().enumerate() {
        let mut positions = ua.match_indices(marker);
        let Some((start, _)) = positions.next() else {
            continue;
        };
        let end = start + marker.len();
        if positions.next().is_some()
            || start
                .checked_sub(1)
                .and_then(|i| ua.as_bytes().get(i))
                .is_some_and(|&b| TOKEN[b as usize])
            || ua.as_bytes().get(end).is_some_and(|&b| TOKEN[b as usize])
        {
            return Err(());
        }
        found.push((start, end, field));
        present[field] = true;
    }
    if found.is_empty() {
        return Ok(None);
    }
    let [name, version, package, build, code] = present;
    if !(name || package) || !(version || build || code) || (code && (version || build)) {
        return Err(());
    }
    let variables = [
        "{name}",
        "{version}",
        if name { "{package}" } else { "{name}" },
        if version { "{build}" } else { "{version}" },
        "{version}",
    ];
    found.sort_unstable_by_key(|part| part.0);
    let mut out = String::with_capacity(ua.len() + 16);
    let mut at = 0;
    for (start, end, field) in found {
        out.push_str(ua.get(at..start).ok_or(())?);
        out.push_str(variables[field]);
        at = end;
    }
    out.push_str(&ua[at..]);
    Ok(Some(out))
}

pub(super) fn bind(key: &mut ProfileKey) -> bool {
    let Some(ua) = key.user_agent.as_deref() else {
        return false;
    };
    match layout(ua, &PROBES) {
        Ok(None) => true,
        Ok(Some(pattern)) => {
            let Ok(template) = pattern.into_boxed_str().try_into() else {
                return false;
            };
            key.app_templates.push(template);
            true
        }
        Err(()) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{PlatformKind, collector};
    use super::*;
    #[test]
    fn exact_product_only() {
        let id = &PROBES.primary;
        let uri = Uri::parse(format!("/report?rama-fp-app={}", id.package)).unwrap();
        assert!(is_primary(&uri));
        assert!(!is_primary(
            &Uri::parse("/report?rama-fp-app=org.ramaproxy.fp").unwrap()
        ));
        for (ua, platform, pattern) in [
            (
                format!(
                    "{}/{} (Linux; U; Android 17; Cronet/143.0.7445.0)",
                    id.package, id.version_code
                ),
                PlatformKind::Android,
                "{name}/{version} (Linux; U; Android 17; Cronet/143.0.7445.0)",
            ),
            (
                format!(
                    "{}/{} CFNetwork/3826.400.120 Darwin/24.3.0",
                    id.name, id.build
                ),
                PlatformKind::IOS,
                "{name}/{version} CFNetwork/3826.400.120 Darwin/24.3.0",
            ),
            (
                format!(
                    "{}/{} ({}; build:{}; iOS 26.5.0) Alamofire/5.12.2",
                    id.name, id.version, id.package, id.build
                ),
                PlatformKind::IOS,
                "{name}/{version} ({package}; build:{build}; iOS 26.5.0) Alamofire/5.12.2",
            ),
        ] {
            let mut key = collector::profile_key(&ua).unwrap();
            key.platform = Some(platform);
            assert!(bind(&mut key), "{key:?}");
            assert_eq!(key.app_templates[0].as_str(), pattern);
            let restored = ProfileKey::from_canonical(&key.canonical(8192).unwrap(), 8192).unwrap();
            assert_eq!(restored.app_templates[0].as_str(), pattern);
            for bad in [
                format!("x{ua}"),
                format!("{ua} {}", id.build),
                format!("{ua} {}", id.version_code),
                format!("{ua} {}", PROBES.calibration.name),
            ] {
                key.user_agent = Some(bad.into());
                assert!(!bind(&mut key));
            }
        }
        let custom = format!("SDK/1 ({}) product={} 100%", id.version, id.name);
        assert_eq!(
            layout(&custom, &PROBES).unwrap().as_deref(),
            Some("SDK/1 ({version}) product={name} 100%")
        );
        let mut literal = collector::profile_key("okhttp/5.3.2").unwrap();
        assert!(bind(&mut literal));
        assert!(literal.app_templates.is_empty());
    }
}
