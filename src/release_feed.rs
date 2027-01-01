use std::time::Duration;

use minisign_verify::{PublicKey, Signature};
use patois::t;
use serde::Deserialize;
use ureq::http::Uri;

use crate::{
	UpdateAvailableResult, UpdateCheckOutcome, UpdateError, UpdaterConfig,
	download::{fetch_signature, verify_signature},
	http, platform,
	version::parse_semver,
};

const FEED_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

#[derive(Debug, Deserialize)]
struct Manifest {
	version: String,
	#[serde(default)]
	release_notes: String,
	download_url: String,
	#[serde(deserialize_with = "deserialize_sha256")]
	sha256: [u8; 32],
}

pub fn check(config: &UpdaterConfig, url: &str) -> Result<UpdateCheckOutcome, UpdateError> {
	let (manifest, signature_url) = fetch(config, url)?;
	available(config, manifest, signature_url)
}

fn fetch(config: &UpdaterConfig, url: &str) -> Result<(Manifest, String), UpdateError> {
	let uri = https_uri(url)?;
	if uri.query().is_some() {
		return Err(UpdateError::InvalidResponse(t("The release feed URL cannot contain a query string.")));
	}
	let signature_url = format!("{url}.minisig");
	let http = http::https_agent(FEED_TIMEOUT);
	let (key, signature) = fetch_signature(config, &http, &signature_url)?;
	let bytes = http
		.get(url)
		.header("User-Agent", &config.user_agent)
		.call()?
		.body_mut()
		.with_config()
		.limit(MAX_MANIFEST_BYTES)
		.read_to_vec()
		.map_err(|e| UpdateError::InvalidResponse(format!("{}: {e}", t("Failed to read release manifest"))))?;
	Ok((verified_manifest(&bytes, &key, &signature)?, signature_url))
}

fn verified_manifest(bytes: &[u8], key: &PublicKey, signature: &Signature) -> Result<Manifest, UpdateError> {
	verify_signature(key, signature, bytes)?;
	parse_manifest(bytes)
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest, UpdateError> {
	serde_json::from_slice(bytes)
		.map_err(|e| UpdateError::InvalidResponse(format!("{}: {e}", t("Failed to parse release JSON"))))
}

fn deserialize_sha256<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
	let text = String::deserialize(deserializer)?;
	let mut digest = [0; 32];
	if text.len() != digest.len() * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
		return Err(serde::de::Error::custom(t("Expected a 64-digit SHA-256 digest.")));
	}
	for (index, byte) in digest.iter_mut().enumerate() {
		let start = index * 2;
		*byte = u8::from_str_radix(&text[start..start + 2], 16).map_err(serde::de::Error::custom)?;
	}
	Ok(digest)
}

fn available(
	config: &UpdaterConfig,
	manifest: Manifest,
	signature_url: String,
) -> Result<UpdateCheckOutcome, UpdateError> {
	let current = parse_semver(&config.current_version)
		.ok_or_else(|| UpdateError::InvalidVersion(t("Current version is not a valid semver.")))?;
	let latest = parse_semver(&manifest.version)
		.ok_or_else(|| UpdateError::InvalidResponse(t("Latest release tag is not a valid semver.")))?;
	if current >= latest {
		return Ok(UpdateCheckOutcome::UpToDate(manifest.version));
	}
	asset_file_name(config, &manifest.download_url)?;
	Ok(UpdateCheckOutcome::UpdateAvailable(UpdateAvailableResult {
		latest_version: manifest.version,
		download_url: manifest.download_url,
		signature_url,
		release_notes: manifest.release_notes,
		sha256: Some(manifest.sha256),
	}))
}

pub fn asset_file_name(config: &UpdaterConfig, url: &str) -> Result<String, UpdateError> {
	let uri = https_uri(url)?;
	let file_name = uri.path().rsplit('/').next().unwrap_or_default();
	let (_, ext) = platform::asset_name_parts(config.install_kind);
	let suffix = format!(".{}", ext.to_ascii_lowercase());
	let has_extension = file_name.to_ascii_lowercase().strip_suffix(&suffix).is_some_and(|stem| !stem.is_empty());
	if !has_extension {
		return Err(UpdateError::NoDownload(t("The release manifest does not name a file for this install kind.")));
	}
	if !file_name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.+".contains(&byte)) {
		return Err(UpdateError::InvalidResponse(t(
			"The file name in the release manifest can only contain letters, digits, and the characters - _ . +",
		)));
	}
	Ok(file_name.to_owned())
}

fn https_uri(url: &str) -> Result<Uri, UpdateError> {
	let invalid = || UpdateError::InvalidResponse(t("Release feed and download URLs must be absolute HTTPS URLs."));
	let uri: Uri = url.parse().map_err(|_| invalid())?;
	if uri.scheme_str() != Some("https") || uri.host().is_none() || url.contains('#') {
		return Err(invalid());
	}
	Ok(uri)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::InstallKind;

	const FEED: &str = "https://updates.example.com/latest.json";
	const MANIFEST: &[u8] = br#"{"version":"1.0.0-beta.17","download_url":"https://updates.example.com/relayme-1.0.0-beta.17.zip","sha256":"6cbac7deb54ff07ea9f5220277632d66b740cc1c04e44b485471aad82aa51042","release_notes":"Fix playback."}"#;
	const KEY: &str = "RWRzaGlwdGVzdCE1pkOMFoR8OPz2n4yzshdYL70aYlMDOCldonJFutc8";
	const SIGNATURE: &str = "untrusted comment: test fixture\nRURzaGlwdGVzdHuG/W10l2N3SuB8sii6hHgQX6jRnaxpq84DhgmEcsJMSvuPFKP22ZK0997CvZ4fptteEs3lW0G7vX0n/aIFLgI=\ntrusted comment: ship-shape test fixture\nWXTgIoF7RlQlR2oyZtHZtT9QLmb5n8zdTKy4GJoz2dIcTV/1lg7MVVmq7m4k5ayNRb5+S1ijGreB8iuOCD2EBQ==";

	fn config(version: &str) -> UpdaterConfig {
		UpdaterConfig::new_for_feed(FEED, "test", "Test App", KEY, version).with_install_kind(InstallKind::Portable)
	}

	#[test]
	fn verifies_the_exact_manifest_bytes_before_using_them() {
		let key = PublicKey::from_base64(KEY).unwrap();
		let signature = Signature::decode(SIGNATURE).unwrap();
		let manifest = verified_manifest(MANIFEST, &key, &signature).unwrap();
		assert_eq!(manifest.version, "1.0.0-beta.17");

		let mut modified = MANIFEST.to_vec();
		modified.push(b' ');
		assert!(matches!(verified_manifest(&modified, &key, &signature), Err(UpdateError::Verification(_))));
	}

	#[test]
	fn offers_only_a_newer_version_with_the_asset_for_this_platform() {
		let installed = config("1.0.0-beta.16");
		let (_, ext) = platform::asset_name_parts(installed.install_kind);
		let mut manifest = parse_manifest(MANIFEST).unwrap();
		manifest.download_url = format!("https://updates.example.com/test-beta17.{ext}");
		let signature_url = format!("{FEED}.minisig");
		let outcome = available(&installed, manifest, signature_url.clone()).unwrap();
		let UpdateCheckOutcome::UpdateAvailable(update) = outcome else { panic!("expected an update") };
		assert_eq!(update.latest_version, "1.0.0-beta.17");
		assert_eq!(update.release_notes, "Fix playback.");
		assert_eq!(update.signature_url, signature_url);
		assert_eq!(update.sha256, Some(parse_manifest(MANIFEST).unwrap().sha256));

		for version in ["1.0.0-beta.17", "1.0.0", "1.0.1"] {
			let outcome =
				available(&config(version), parse_manifest(MANIFEST).unwrap(), signature_url.clone()).unwrap();
			assert!(matches!(outcome, UpdateCheckOutcome::UpToDate(_)));
		}
	}

	#[test]
	fn rejects_insecure_urls_invalid_filenames_and_bad_digests() {
		let installed = config("1.0.0-beta.16");
		let (_, ext) = platform::asset_name_parts(installed.install_kind);
		let http = format!("http://updates.example.com/test.{ext}");
		let encoded_filename = format!("https://updates.example.com/test%2Ffile.{ext}");
		assert!(matches!(asset_file_name(&installed, &http), Err(UpdateError::InvalidResponse(_))));
		assert!(matches!(asset_file_name(&installed, &encoded_filename), Err(UpdateError::InvalidResponse(_))));
		let other_kind = "https://updates.example.com/test.other";
		assert!(matches!(asset_file_name(&installed, other_kind), Err(UpdateError::NoDownload(_))));
		let build_metadata = format!("https://updates.example.com/test-1.0.0+5.{ext}");
		assert_eq!(asset_file_name(&installed, &build_metadata).unwrap(), format!("test-1.0.0+5.{ext}"));
		assert!(
			parse_manifest(br#"{"version":"1.0.0","download_url":"https://example.com/app.zip","sha256":"x"}"#)
				.is_err()
		);
	}
}
