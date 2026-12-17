//! Bounded file and database loading for the profile viewer.

use super::display::{Row, VIEWER_BYTES, push_row};
use crate::{
    cmd::serve::fp::{CountedProfileSource, ReadBudget},
    utils::terminal::display_text,
};
use rama::{
    error::{BoxError, BoxErrorExt as _},
    ua::profile::{
        analysis::profile::ProfileAnalysisLimits,
        format::{
            archive::{ProfileArchiveLimits, load_profile_archive_snapshot},
            compiled::{is_compiled_profile_set, try_load_compiled_profiles},
            compressed::{decompress_profile_archive, is_compressed_profile_archive},
            input::{try_load_embedded_profiles, try_load_profiles_json},
        },
        model::ua::UserAgentProfile,
    },
    utils::fs::TempDir,
};
use std::{
    fmt::Write as _,
    fs::File,
    io::{self, BufWriter, Read as _, Seek as _, Write},
    path::PathBuf,
};

/// Loaded summaries and the description of their file or database partition.
pub(super) struct Overview {
    pub(super) rows: Vec<Row>,
    pub(super) label: String,
}

pub(super) async fn load(
    path: Option<PathBuf>,
    authorized: bool,
    days: u32,
) -> Result<Overview, BoxError> {
    let mut source_label = path.as_ref().map_or_else(
        || {
            format!(
                "fingerprint database / {} / {} days",
                if authorized { "authorized" } else { "public" },
                days
            )
        },
        |path| display_text(&path.to_string_lossy()),
    );
    let rows = if let Some(path) = path {
        tokio::task::spawn_blocking(move || file_rows(path, authorized)).await??
    } else {
        // The viewer keeps rows within its own byte bound, not an archive's work bound.
        let mut source = CountedProfileSource::open(
            authorized,
            days,
            ProfileArchiveLimits::default().profiles,
            ReadBudget::PerProfile,
        )
        .await?;
        let mut rows = Vec::new();
        let mut remaining = VIEWER_BYTES;
        let day = source.day();
        while let Some(profile) = source.next().await? {
            let entry = profile.entry;
            let row = tokio::task::spawn_blocking(move || {
                let entry =
                    entry.analyze(authorized, day, days, ProfileAnalysisLimits::default())?;
                Row::from_profile(UserAgentProfile::from_captured(entry.analysis))
            })
            .await??;
            push_row(&mut rows, &mut remaining, row)?;
        }
        let tally = source.tally();
        if tally.truncated > 0 {
            write!(
                source_label,
                " / {} profiles limited to their best-supported scopes",
                tally.truncated,
            )?;
        }
        if !tally.over_profile_bound.is_empty() {
            write!(
                source_label,
                " / {} over-limit profiles skipped",
                tally.over_profile_bound.len(),
            )?;
        }
        if tally.over_count {
            write!(source_label, " / profile count bound reached")?;
        }
        rows
    };
    Ok(Overview {
        rows,
        label: source_label,
    })
}

/// Decoded captures of the profiles compiled into this build.
pub(super) fn embedded_json(mut output: impl Write) -> Result<(), BoxError> {
    // The full built-in set can exceed the in-memory inspection budget.
    // Stage it privately so a serialization error leaves stdout untouched.
    let directory = TempDir::new_sync()?;
    let mut file = directory.anonymous_file_sync()?;
    {
        let profiles: Vec<_> = try_load_embedded_profiles()?
            .filter_map(|profile| profile.captured)
            .collect();
        let mut buffer = BufWriter::new(&mut file);
        super::inspect::write_profiles_json(
            &mut buffer,
            profiles.iter().map(|profile| &**profile),
        )?;
        buffer.flush()?;
    }
    file.rewind()?;
    io::copy(&mut file, &mut output)?;
    Ok(())
}

/// The profiles compiled into this build, as `rama send --emulate` uses them by default.
pub(super) fn embedded() -> Result<Overview, BoxError> {
    let mut rows = Vec::new();
    let mut remaining = VIEWER_BYTES;
    for profile in try_load_embedded_profiles()? {
        push_row(&mut rows, &mut remaining, Row::from_profile(profile)?)?;
    }
    Ok(Overview {
        rows,
        label: "embedded profiles".to_owned(),
    })
}

pub(super) fn read_profile_file(path: PathBuf) -> Result<Vec<u8>, BoxError> {
    let limits = ProfileArchiveLimits::default();
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limits.bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limits.bytes {
        return Err(BoxError::from_static_str(
            "profile input byte limit exceeded",
        ));
    }
    if is_compressed_profile_archive(&bytes) {
        return decompress_profile_archive(&bytes, limits.bytes);
    }
    Ok(bytes)
}

fn file_rows(path: PathBuf, authorized: bool) -> Result<Vec<Row>, BoxError> {
    let limits = ProfileArchiveLimits::default();
    let bytes = read_profile_file(path)?;
    let profiles = if is_compiled_profile_set(&bytes) {
        try_load_compiled_profiles(&bytes)?
    } else if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{') {
        load_profile_archive_snapshot(&bytes, authorized, limits)?
            .into_vec()
            .into_iter()
            .map(|entry| UserAgentProfile::from_captured(entry.analysis))
            .collect()
    } else {
        try_load_profiles_json(&bytes)?
    };
    let mut rows = Vec::new();
    let mut remaining = VIEWER_BYTES;
    for profile in profiles {
        push_row(&mut rows, &mut remaining, Row::from_profile(profile)?)?;
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::{
        ua::profile::{
            evidence::ProfileEvidence,
            format::archive::{ProfileArchiveEntry, ProfileArchiveWriter},
            model::identity::ProfileKey,
        },
        utils::octets::kib,
    };

    #[test]
    fn viewer_loads_partial_profiles_and_escapes_terminal_controls() {
        let directory = TempDir::new_sync().unwrap();
        let file = directory.path().join("profiles.json");
        let mut key = ProfileKey::new("library\u{1b}[31m");
        key.user_agent = Some("library/1.2\u{1b}[31m".into());
        let archive =
            ProfileArchiveWriter::new(Vec::new(), false, 100, 14, ProfileArchiveLimits::default())
                .unwrap()
                .write_profile(ProfileArchiveEntry {
                    evidence: ProfileEvidence {
                        format_version: 1,
                        profile: key.canonical(kib(16)).unwrap(),
                        scopes: Box::default(),
                    },
                    sampler_seed: [0; 32],
                })
                .unwrap()
                .finish()
                .unwrap();
        std::fs::write(&file, archive).unwrap();
        let rows = file_rows(file.clone(), false).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].summary().contains('\u{1b}'));
        assert!(!rows[0].client.contains('\u{1b}'));
        assert!(!rows[0].user_agent.contains('\u{1b}'));
        assert!(rows[0].summary().contains("none observed"));
        std::fs::write(&file, br#"[{"uastr":"library"}]"#).unwrap();
        file_rows(file, false).unwrap_err();
    }

    #[test]
    fn viewer_lists_every_embedded_profile() {
        let overview = embedded().unwrap();
        assert_eq!(overview.label, "embedded profiles");
        assert_eq!(
            overview.rows.len(),
            try_load_embedded_profiles().unwrap().count()
        );
        assert!(!overview.rows.is_empty());
    }

    #[test]
    fn filters_read_like_an_auto_detected_user_agent() {
        let rows = embedded().unwrap().rows;
        let matching =
            |filter: &str| -> Vec<&Row> { rows.iter().filter(|row| row.matches(filter)).collect() };
        let mobile_firefox = matching("mobile firefox");
        assert!(!mobile_firefox.is_empty());
        assert!(
            mobile_firefox
                .iter()
                .all(|row| row.client == "Firefox" && row.device == "Mobile")
        );
        let desktop_chrome = matching("Desktop Chrome h3");
        assert!(!desktop_chrome.is_empty());
        assert!(
            desktop_chrome
                .iter()
                .all(|row| row.client == "Chromium" && row.device == "Desktop" && row.protocols[2])
        );
        // Words that name no class match the row text, such as a version or a UA fragment.
        let edge = matching("chrome edg/");
        assert!(!edge.is_empty());
        assert!(edge.iter().all(|row| row.user_agent.contains("Edg/")));
        let iphone = matching("iphone safari");
        assert!(!iphone.is_empty());
        assert!(
            iphone
                .iter()
                .all(|row| row.platform == "iOS" && row.client == "Safari")
        );
        // As in auto-detection, the parser's browser precedence decides mixed descriptions.
        let mixed = matching("firefox safari");
        assert!(!mixed.is_empty());
        assert!(mixed.iter().all(|row| row.client == "Firefox"));
        assert!(matching("firefox 9999").is_empty());
    }
}
