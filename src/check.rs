use patois::t;

use crate::{
	UpdateError, UpdaterConfig,
	github::{self, AssetPair, GithubRelease},
	release_feed,
	version::{Version, parse_semver},
};

const SHORT_HASH_LEN: usize = 7;

/// Which release stream to check against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateChannel {
	/// Compare semantic versions using a GitHub release or a self-hosted feed.
	#[default]
	Stable,
	/// Compare short commit hashes against a rolling `"latest"` pre-release tag.
	Dev,
}

/// A newer release that can be downloaded with [`download_update_file`](crate::download_update_file).
#[derive(Debug)]
pub struct UpdateAvailableResult {
	/// Release tag on the stable channel, or `dev-{short hash}` on the dev channel.
	pub latest_version: String,
	/// URL of the release asset for this platform and install kind.
	pub download_url: String,
	/// URL of the minisign signature for the asset or self-hosted manifest.
	pub signature_url: String,
	/// Markdown release notes. On the dev channel, only the commits newer than the running build.
	pub release_notes: String,
	/// SHA-256 of the asset, from the signed manifest of a self-hosted feed.
	pub(crate) sha256: Option<[u8; 32]>,
}

/// Result of a successful update check.
#[derive(Debug)]
pub enum UpdateCheckOutcome {
	/// A newer release exists.
	UpdateAvailable(UpdateAvailableResult),
	/// The running app is current. Holds the latest version found.
	UpToDate(String),
}

/// Check whether an update is available for the app described by `config`.
///
/// [`UpdateChannel::Stable`] compares [`UpdaterConfig::current_version`] against the latest
/// release version. [`UpdateChannel::Dev`] compares [`UpdaterConfig::current_commit`] against the
/// rolling GitHub `"latest"` release.
///
/// # Errors
///
/// Returns [`UpdateError`] on network failure, HTTP error, invalid version strings, or missing
/// release assets.
pub fn check_for_updates(config: &UpdaterConfig, channel: UpdateChannel) -> Result<UpdateCheckOutcome, UpdateError> {
	if let Some(url) = &config.release_feed_url {
		return match channel {
			UpdateChannel::Stable => release_feed::check(config, url),
			UpdateChannel::Dev => {
				Err(UpdateError::InvalidResponse(t("Self-hosted feeds require the stable update channel.")))
			}
		};
	}
	match channel {
		UpdateChannel::Stable => check_stable(config),
		UpdateChannel::Dev => check_dev(config),
	}
}

fn check_stable(config: &UpdaterConfig) -> Result<UpdateCheckOutcome, UpdateError> {
	let current = parse_semver(&config.current_version)
		.ok_or_else(|| UpdateError::InvalidVersion(t("Current version is not a valid semver.")))?;
	// Someone on a pre-release wants the next one too, which GitHub's latest release never is.
	let (release, latest) = if current.is_pre_release() {
		newest_release(github::fetch_releases(config)?)
			.ok_or_else(|| UpdateError::InvalidResponse(t("No release has a valid semver tag.")))?
	} else {
		let release = github::fetch_latest_release(config)?;
		let latest = parse_semver(&release.tag_name)
			.ok_or_else(|| UpdateError::InvalidResponse(t("Latest release tag is not a valid semver.")))?;
		(release, latest)
	};
	if current >= latest {
		return Ok(UpdateCheckOutcome::UpToDate(release.tag_name));
	}
	let notes = release.body.clone().unwrap_or_default();
	update_available(config, &release, release.tag_name.clone(), notes)
}

/// Tags that aren't versions, such as the dev channel's rolling `latest`, are skipped.
fn newest_release(releases: Vec<GithubRelease>) -> Option<(GithubRelease, Version)> {
	releases
		.into_iter()
		.filter(|release| !release.draft)
		.filter_map(|release| parse_semver(&release.tag_name).map(|version| (release, version)))
		.max_by(|(_, a), (_, b)| a.cmp(b))
}

fn check_dev(config: &UpdaterConfig) -> Result<UpdateCheckOutcome, UpdateError> {
	let release = github::fetch_release_by_tag(config, "latest")?;
	let raw_notes = release.body.clone().unwrap_or_default();
	let commit_lines: Vec<&str> = raw_notes.lines().filter(|l| l.trim().starts_with("- ")).collect();
	let current_commit = config.current_commit.as_str();
	let short_current = current_commit.get(..SHORT_HASH_LEN).unwrap_or(current_commit);
	if commit_lines.is_empty() {
		return Ok(UpdateCheckOutcome::UpToDate(format!("dev-{short_current}")));
	}
	let latest_hash = commit_lines.first().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("latest");
	let latest_version = format!("dev-{latest_hash}");
	if short_current == latest_hash {
		return Ok(UpdateCheckOutcome::UpToDate(latest_version));
	}
	let position =
		if short_current.is_empty() { None } else { commit_lines.iter().position(|l| l.contains(short_current)) };
	match position {
		Some(0) => Ok(UpdateCheckOutcome::UpToDate(latest_version)),
		Some(pos) => {
			let new_notes = commit_lines[..pos].join("\n");
			update_available(config, &release, latest_version, new_notes)
		}
		// Commit not found in recent history; assume it's old and offer full update.
		None => update_available(config, &release, latest_version, raw_notes),
	}
}

fn update_available(
	config: &UpdaterConfig,
	release: &GithubRelease,
	latest_version: String,
	release_notes: String,
) -> Result<UpdateCheckOutcome, UpdateError> {
	let AssetPair { download_url, signature_url } = github::require_asset_pair(config, release)?;
	Ok(UpdateCheckOutcome::UpdateAvailable(UpdateAvailableResult {
		latest_version,
		download_url,
		signature_url,
		release_notes,
		sha256: None,
	}))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn newest(tags: &[(&str, bool)]) -> Option<String> {
		newest_release(tags.iter().map(|(tag, draft)| GithubRelease::for_test(tag, *draft)).collect())
			.map(|(release, _)| release.tag_name)
	}

	/// What someone on `1.0.0-alpha.1` is offered: the next alpha, then the release, never a draft or the dev channel's tag.
	#[test]
	fn the_newest_release_is_picked_by_precedence() {
		assert_eq!(
			newest(&[("latest", false), ("v1.0.0-alpha.2", false), ("v1.0.0-alpha.1", false)]).as_deref(),
			Some("v1.0.0-alpha.2")
		);
		assert_eq!(
			newest(&[("v1.0.0-rc.1", false), ("v1.0.0", false), ("v1.0.0-beta.11", false)]).as_deref(),
			Some("v1.0.0")
		);
		assert_eq!(newest(&[("v1.0.0", true), ("v1.0.0-alpha.2", false)]).as_deref(), Some("v1.0.0-alpha.2"));
		assert_eq!(newest(&[("latest", false)]), None);
	}
}
