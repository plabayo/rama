//! Application identity in captured User-Agent products.
use crate::profile::format::canonical::ProfileDataError;
use rama_core::{bytes::Bytes, extensions::Extension};
use rama_http::{HeaderValue, header};
use serde::{Deserialize, Serialize, Serializer};
use std::sync::{Arc, OnceLock};

use rama_utils::{
    byte_set::{set_ascii_alphanum, set_each},
    str::{TextTemplate, arcstr::ArcStr, smol_str::SmolStr},
};

/// Identity for native profiles. A request extension overrides the layer default.
/// Profiles without templates ignore this value.
#[derive(Clone, Debug, Extension)]
#[extension(tags(ua, http))]
pub struct AppIdentity {
    name: SmolStr,
    version: SmolStr,
    package: Option<SmolStr>,
    build: Option<SmolStr>,
}

fn token(value: &str) -> Result<SmolStr, ProfileDataError> {
    const TOKEN: [bool; 256] = set_each(set_ascii_alphanum([false; 256]), b".-_+");
    if value.is_empty() || value.len() > 255 || !value.bytes().all(|b| TOKEN[b as usize]) {
        return Err(ProfileDataError::Invalid("app identity token"));
    }
    Ok(value.into())
}

impl AppIdentity {
    /// Set the product name and version. The package and build default to these values.
    pub fn try_new(name: &str, version: &str) -> Result<Self, ProfileDataError> {
        Ok(Self {
            name: token(name)?,
            version: token(version)?,
            package: None,
            build: None,
        })
    }

    /// Set the package or bundle identifier.
    pub fn try_with_package(mut self, package: &str) -> Result<Self, ProfileDataError> {
        self.package = Some(token(package)?);
        Ok(self)
    }

    /// Set the optional build number. Defaults to the version.
    pub fn try_with_build(mut self, build: &str) -> Result<Self, ProfileDataError> {
        self.build = Some(token(build)?);
        Ok(self)
    }
}

type Rendered = Result<(ArcStr, HeaderValue), ProfileDataError>;

#[derive(Debug)]
struct Compiled {
    template: TextTemplate<usize>,
    default: OnceLock<(&'static str, Rendered)>,
}

/// A parsed User-Agent layout. The same variables can appear in any order,
/// in any position and more than once. Clones share the compiled form.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "Box<str>")]
pub struct AppTemplate(Arc<Compiled>);

impl Serialize for AppTemplate {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl TryFrom<Box<str>> for AppTemplate {
    type Error = ProfileDataError;
    fn try_from(source: Box<str>) -> Result<Self, Self::Error> {
        if source.len() > 8192 || !source.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return Err(ProfileDataError::Invalid("app User-Agent text"));
        }
        let template = TextTemplate::try_bind(source, |name| match name {
            "name" => Some(0),
            "version" => Some(1),
            "package" => Some(2),
            "build" => Some(3),
            _ => None,
        })
        .map_err(|_syntax| ProfileDataError::Invalid("app User-Agent template"))?;
        if !(1..=32).contains(&template.keys().len()) {
            return Err(ProfileDataError::Invalid("app User-Agent variable count"));
        }
        Ok(Self(Arc::new(Compiled {
            template,
            default: OnceLock::new(),
        })))
    }
}
impl AppTemplate {
    /// The original template, with its variables intact.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.template.as_str()
    }

    /// Render a validated header, borrowing the configured process identity by default.
    pub fn header(&self, identity: Option<&AppIdentity>) -> Result<HeaderValue, ProfileDataError> {
        self.render(identity).map(|(_, value)| value)
    }

    pub(crate) fn render(&self, identity: Option<&AppIdentity>) -> Rendered {
        if let Some(id) = identity {
            return self.expand([
                &id.name,
                &id.version,
                id.package.as_deref().unwrap_or(&id.name),
                id.build.as_deref().unwrap_or(&id.version),
            ]);
        }
        let product = header::identity();
        let make = || {
            let (name, version) = product
                .split_once('/')
                .unwrap_or((product, rama_utils::info::VERSION));
            self.expand([name, version, name, version])
        };
        let (cached, value) = self.0.default.get_or_init(|| (product, make()));
        if *cached == product {
            value.clone()
        } else {
            make()
        }
    }

    fn expand(&self, fields: [&str; 4]) -> Rendered {
        let c = &self.0;
        let text = c
            .template
            .render_arc(|&i| fields[i])
            .map_err(|_invalid| ProfileDataError::Invalid("app identity text"))?;
        let header = HeaderValue::from_maybe_shared(Bytes::from_owner(text.clone()))
            .map_err(|_invalid| ProfileDataError::Invalid("rendered User-Agent"))?;
        Ok((text, header))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_is_data() {
        let id = AppIdentity::try_new("Maps+", "2.1")
            .unwrap()
            .try_with_package("com.example.maps")
            .unwrap()
            .try_with_build("42")
            .unwrap();
        for (pattern, expected) in [
            (
                "{name}/{version} (Linux; Cronet/143)",
                "Maps+/2.1 (Linux; Cronet/143)",
            ),
            (
                "SDK/1 ({version} {name} 100%) {name}",
                "SDK/1 (2.1 Maps+ 100%) Maps+",
            ),
            (
                "{name}/{version} ({package}; build:{build}; iOS 18) Alamofire/5",
                "Maps+/2.1 (com.example.maps; build:42; iOS 18) Alamofire/5",
            ),
        ] {
            let template = AppTemplate::try_from(Box::<str>::from(pattern)).unwrap();
            assert_eq!(template.header(Some(&id)).unwrap(), expected);
            let default = template.header(None).unwrap();
            assert_eq!(
                default.as_bytes().as_ptr(),
                template.header(None).unwrap().as_bytes().as_ptr()
            );
        }
    }

    #[test]
    fn minimal_identity_and_header_share_storage() {
        let id = AppIdentity::try_new("Maps", "2.1").unwrap();
        let t = AppTemplate::try_from(Box::<str>::from(
            "prefix {name}/{version} ({package}; build:{build})",
        ))
        .unwrap();
        let (text, header) = t.render(Some(&id)).unwrap();
        assert_eq!(header, "prefix Maps/2.1 (Maps; build:2.1)");
        assert_eq!(text.as_bytes().as_ptr(), header.as_bytes().as_ptr());
    }
    #[test]
    fn identity_token_byte_set() {
        for b in 0..=127u8 {
            assert_eq!(
                token(&char::from(b).to_string()).is_ok(),
                b.is_ascii_alphanumeric() || b".-_+".contains(&b)
            );
        }
        token(&"a".repeat(255)).unwrap();
        token(&"a".repeat(256)).unwrap_err();
    }
    #[test]
    fn malformed_templates_and_unsafe_identities_are_refused() {
        for value in ["", "app/1", "a\r\nX-Injected: yes", "{name}", "a;b"] {
            AppIdentity::try_new(value, "1").unwrap_err();
            AppIdentity::try_new("App", value).unwrap_err();
            let id = AppIdentity::try_new("App", "1").unwrap();
            id.clone().try_with_package(value).unwrap_err();
            id.try_with_build(value).unwrap_err();
        }
        for value in [
            "literal",
            "{name}/{version} {unknown}",
            "{name}/{build} a\n",
            "{+name}",
        ] {
            AppTemplate::try_from(Box::<str>::from(value)).unwrap_err();
        }
    }
}
