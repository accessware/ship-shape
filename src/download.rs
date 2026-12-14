use std::{
	fs::{self, File},
	io::{Read, Write},
	path::PathBuf,
	sync::atomic::{AtomicBool, Ordering},
	time::{Duration, Instant},
};

use minisign_verify::{PublicKey, Signature};
use patois::t;
use sha2::{Digest, Sha256};

use crate::{UpdateError, UpdaterConfig, http, platform, release_feed};

const DOWNLOAD_TIMEOUT: Duration = Duration::from_mins(10);
const CHUNK_SIZE: usize = 8192;
/// Often enough to tell a slow download from a stuck one, rarely enough to keep the log short.
const LOG_EVERY: u64 = 4 * 1024 * 1024;

/// A partially downloaded or unverified file that is deleted when dropped.
struct TempDownload(PathBuf);

impl Drop for TempDownload {
	fn drop(&mut self) {
		let _ = fs::remove_file(&self.0);
	}
}

/// Download `url`, verify it against its minisign signature or signed release manifest, and return its local path.
///
/// For a self-hosted feed, `signature_url` refers to the manifest's detached signature.
/// `progress_callback(downloaded, total)` is called after each chunk. The total may be zero if
/// the server omits `Content-Length`.
///
/// `cancelled` is polled between network operations and after every chunk read; as soon as it is
/// set to `true` the download stops, any partially written file is removed, and
/// [`UpdateError::Cancelled`] is returned. This keeps cancellation responsive instead of letting a
/// slow or stalled transfer run to completion (or time out) in the background after the user has
/// already dismissed the progress dialog.
///
/// The destination folder depends on the platform and [`UpdaterConfig::install_kind`]. A portable
/// Windows zip or Linux tar.gz lands next to the current executable so that the extraction script
/// can overwrite in place. A Linux `AppImage` lands in a per-user cache directory. Everything else
/// lands in the system temp directory.
///
/// # Errors
///
/// Returns [`UpdateError`] on network failure, HTTP error, I/O error, cancellation, or signature
/// verification failure.
pub fn download_update_file(
	config: &UpdaterConfig,
	url: &str,
	signature_url: &str,
	cancelled: &AtomicBool,
	mut progress_callback: impl FnMut(u64, u64),
) -> Result<PathBuf, UpdateError> {
	let started = Instant::now();
	tracing::info!(url, "downloading update");
	let (http, file_name, integrity) = if let Some(feed_url) = &config.release_feed_url {
		let (manifest, expected_signature_url) = release_feed::fetch(config, feed_url)?;
		if manifest.download_url != url || expected_signature_url != signature_url {
			return Err(UpdateError::Verification(t("The release feed changed. Check for updates again.")));
		}
		let file_name = release_feed::asset_file_name(config, url)?;
		(http::https_agent(DOWNLOAD_TIMEOUT), file_name, Integrity::Sha256(manifest.sha256))
	} else {
		let http = http::agent(DOWNLOAD_TIMEOUT);
		let (key, signature) = fetch_signature(config, &http, signature_url)?;
		let file_name = url.rsplit('/').next().unwrap_or("update.bin").to_owned();
		(http, file_name, Integrity::Minisign(key, Box::new(signature)))
	};
	check_cancelled(cancelled)?;
	let resp = http.get(url).header("User-Agent", &config.user_agent).call()?;
	let total_size = resp
		.headers()
		.get("Content-Length")
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.parse::<u64>().ok())
		.unwrap_or(0);
	tracing::info!(total_size, elapsed_ms = started.elapsed().as_millis(), "update download started");
	let download_dir = platform::download_dir(config)?;
	#[cfg(target_os = "macos")]
	let private_dir = tempfile::Builder::new()
		.prefix("ship-shape-download-")
		.tempdir_in(&download_dir)
		.map_err(|e| UpdateError::Io(format!("{}: {e}", t("Failed to create private download directory"))))?;
	#[cfg(target_os = "macos")]
	let download_dir = private_dir.path();
	let final_path = download_dir.join(&file_name);
	let temp = TempDownload(final_path.with_file_name(format!("{file_name}.tmp")));
	let mut file =
		File::create(&temp.0).map_err(|e| UpdateError::Io(format!("{}: {e}", t("Failed to create file"))))?;
	let mut downloaded: u64 = 0;
	let mut buffer = [0u8; CHUNK_SIZE];
	let mut body = resp.into_body();
	let mut reader = body.as_reader();
	loop {
		check_cancelled(cancelled)?;
		let n = reader.read(&mut buffer).map_err(|e| UpdateError::Network(e.to_string()))?;
		if n == 0 {
			break;
		}
		file.write_all(&buffer[..n]).map_err(|e| UpdateError::Io(format!("{}: {e}", t("Failed to write file"))))?;
		let before = downloaded;
		downloaded += n as u64;
		if downloaded / LOG_EVERY > before / LOG_EVERY {
			tracing::debug!(downloaded, total_size, elapsed_ms = started.elapsed().as_millis(), "update downloading");
		}
		progress_callback(downloaded, total_size);
	}
	drop(file);
	tracing::info!(downloaded, elapsed_ms = started.elapsed().as_millis(), "update downloaded, verifying it");
	let data = fs::read(&temp.0)
		.map_err(|e| UpdateError::Io(format!("{}: {e}", t("Failed to read file for verification"))))?;
	integrity.verify(&data)?;
	fs::rename(&temp.0, &final_path)
		.map_err(|e| UpdateError::Io(format!("{}: {e}", t("Failed to rename verified file"))))?;
	#[cfg(target_os = "macos")]
	let _ = private_dir.keep();
	tracing::info!(elapsed_ms = started.elapsed().as_millis(), "update verified");
	Ok(final_path)
}

enum Integrity {
	Minisign(PublicKey, Box<Signature>),
	Sha256([u8; 32]),
}

impl Integrity {
	fn verify(&self, bytes: &[u8]) -> Result<(), UpdateError> {
		match self {
			Self::Minisign(key, signature) => verify_signature(key, signature, bytes),
			Self::Sha256(expected) => {
				if Sha256::digest(bytes).as_slice() != expected {
					return Err(UpdateError::Verification(t(
						"The download does not match the signed release manifest.",
					)));
				}
				Ok(())
			}
		}
	}
}

pub fn fetch_signature(
	config: &UpdaterConfig,
	http: &ureq::Agent,
	url: &str,
) -> Result<(PublicKey, Signature), UpdateError> {
	let key = PublicKey::from_base64(&config.minisign_public_key)
		.map_err(|e| UpdateError::Verification(format!("{}: {e}", t("Invalid public key"))))?;
	let signature_text = http
		.get(url)
		.header("User-Agent", &config.user_agent)
		.call()?
		.body_mut()
		.with_config()
		.limit(8192)
		.read_to_string()
		.map_err(|e| UpdateError::Network(format!("{}: {e}", t("Failed to read signature"))))?;
	let signature = Signature::decode(&signature_text)
		.map_err(|e| UpdateError::Verification(format!("{}: {e}", t("Invalid signature"))))?;
	Ok((key, signature))
}

pub fn verify_signature(key: &PublicKey, signature: &Signature, bytes: &[u8]) -> Result<(), UpdateError> {
	key.verify(bytes, signature, true)
		.map_err(|e| UpdateError::Verification(format!("{}: {e}", t("Signature verification failed"))))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), UpdateError> {
	if cancelled.load(Ordering::Relaxed) {
		tracing::info!("update download cancelled");
		Err(UpdateError::Cancelled)
	} else {
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn rejects_an_artifact_that_does_not_match_the_signed_digest() {
		let digest = Integrity::Sha256(Sha256::digest(b"fixture package").into());
		assert!(digest.verify(b"fixture package").is_ok());
		assert!(matches!(digest.verify(b"modified package"), Err(UpdateError::Verification(_))));
	}
}
