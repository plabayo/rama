use rama_core::error::BoxError;

#[cfg(feature = "embed-profiles")]
use crate::profile::format::compiled::try_load_compiled_profiles;
use crate::profile::{
    format::{
        archive::{ProfileArchiveLimits, load_recorded_profile_archive_snapshot},
        canonical::ProfileDataError,
    },
    model::ua::UserAgentProfile,
};

/// Load the profiles embedded with the rama-ua crate.
///
/// The embedded file is a precompiled profile set, analyzed when it was exported,
/// so loading only decompresses and decodes it.
/// This function is only available if the `embed-profiles` feature is enabled.
#[cfg(feature = "embed-profiles")]
#[cfg_attr(docsrs, doc(cfg(feature = "embed-profiles")))]
pub fn try_load_embedded_profiles() -> Result<impl Iterator<Item = UserAgentProfile>, BoxError> {
    Ok(try_load_compiled_profiles(include_bytes!("embed_profiles.bin"))?.into_iter())
}

/// Load a profile archive, exactly as it was on the day it was exported.
///
/// No embedded or synthetic data fills missing components.
pub fn try_load_profiles_json(bytes: &[u8]) -> Result<Vec<UserAgentProfile>, BoxError> {
    if bytes.len() > ProfileArchiveLimits::default().bytes {
        return Err(ProfileDataError::LimitExceeded("profile input bytes").into());
    }
    Ok(
        load_recorded_profile_archive_snapshot(bytes, ProfileArchiveLimits::default())?
            .into_vec()
            .into_iter()
            .map(|entry| UserAgentProfile::from_captured(entry.analysis))
            .collect(),
    )
}

#[cfg(all(test, feature = "embed-profiles"))]
mod tests {
    use super::*;
    use crate::UserAgentKind;

    #[test]
    fn embedded_profiles_are_counted_archive_captures_including_h3_and_quic() {
        let profiles: Vec<_> = try_load_embedded_profiles().unwrap().collect();
        assert!(profiles.iter().all(|profile| profile.captured.is_some()));
        assert!(profiles.iter().any(|profile| {
            let components = &profile.captured.as_ref().unwrap().components;
            profile.ua_kind == Some(UserAgentKind::Firefox)
                && components.h3.is_some()
                && components.tls_quic.is_some()
                && components.quic.is_some()
        }));
    }
}
