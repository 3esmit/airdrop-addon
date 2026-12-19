use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData};
use windows::core::PCWSTR;

use crate::airdrop::Identity;

const MAX_PROFILE: u64 = 512 * 1024;
const MAX_PEERS: usize = 128;
const MAX_HISTORY: usize = 50;

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
pub(crate) struct Profile {
    pub(crate) destination: Option<PathBuf>,
    pub(crate) history: Vec<HistoryEntry>,
    peers: BTreeMap<String, String>,
    identity: Option<StoredIdentity>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct HistoryEntry {
    pub(crate) path: PathBuf,
    pub(crate) outgoing: bool,
    pub(crate) items: usize,
}

#[derive(Deserialize, Serialize)]
struct StoredIdentity {
    certificate: Vec<u8>,
    private_key: Vec<u8>,
}

pub(crate) fn directory() -> Result<PathBuf> {
    let root = std::env::var_os("RUSTYFILES_CONFIG_DIR").filter(|path| !path.is_empty());
    let dir = if let Some(root) = root {
        PathBuf::from(root).join("airdrop-data")
    } else {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Windows local app data is unavailable")?)
            .join("rustyfiles-addons").join("airdrop-data")
    };
    Ok(dir)
}

fn location() -> Result<PathBuf> { Ok(directory()?.join("profile.dpapi")) }

fn protected(mut input: Vec<u8>, write: bool) -> Result<Vec<u8>> {
    let source = CRYPT_INTEGER_BLOB { cbData: input.len().try_into()?, pbData: input.as_mut_ptr() };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // The default DPAPI scope is the current Windows account. Neither path asks for a password.
    let result = unsafe {
        if write {
            CryptProtectData(&source, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(&source, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        }
    };
    input.fill(0);
    result?;
    ensure!(!output.pbData.is_null(), "Empty AirDrop profile");
    let bytes = unsafe {
        let buf = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = buf.to_vec();
        buf.fill(0);
        LocalFree(Some(HLOCAL(output.pbData.cast())));
        result
    };
    Ok(bytes)
}

fn write_at(path: &Path, profile: &Profile) -> Result<()> {
    let data = protected(serde_json::to_vec(profile)?, true)?;
    ensure!(data.len() as u64 <= MAX_PROFILE, "AirDrop profile is too large");
    let folder = path.parent().context("AirDrop profile has no folder")?;
    std::fs::create_dir_all(folder)?;
    let mut file = tempfile::NamedTempFile::new_in(folder)?;
    file.write_all(&data)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

fn load_at(path: &Path) -> Result<Profile> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Profile::default()),
        Err(err) => return Err(err.into()),
    };
    let mut data = Vec::new();
    file.take(MAX_PROFILE + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= MAX_PROFILE, "AirDrop profile is too large");
    let mut decoded = protected(data, false)?;
    let result = serde_json::from_slice(&decoded);
    decoded.fill(0);
    let result: Profile = result?;
    ensure!(result.peers.len() <= MAX_PEERS && result.history.len() <= MAX_HISTORY, "Invalid AirDrop profile");
    Ok(result)
}

impl Profile {
    pub(crate) fn load() -> Result<Self> { load_at(&location()?) }

    pub(crate) fn save(&self) -> Result<()> { write_at(&location()?, self) }

    pub(crate) fn remember(&mut self, path: PathBuf) {
        self.record(path, false, 1);
    }

    pub(crate) fn record(&mut self, path: PathBuf, outgoing: bool, items: usize) {
        self.history.retain(|entry| entry.path != path || entry.outgoing != outgoing);
        self.history.insert(0, HistoryEntry { path, outgoing, items });
        self.history.truncate(MAX_HISTORY);
    }

    pub(crate) fn identity(&mut self) -> Result<Identity> {
        if let Some(identity) = &self.identity {
            return Ok(Identity::from_parts(
                CertificateDer::from(identity.certificate.clone()),
                PrivatePkcs8KeyDer::from(identity.private_key.clone()),
            ));
        }
        let identity = Identity::generate()?;
        self.identity = Some(StoredIdentity {
            certificate: identity.cert.to_vec(),
            private_key: identity.key.secret_pkcs8_der().to_vec(),
        });
        self.save()?;
        Ok(identity)
    }

    pub(crate) fn trusted(&self, authenticated_fingerprint: Option<&str>) -> bool {
        authenticated_fingerprint.is_some_and(|fingerprint| self.peers.contains_key(fingerprint))
    }

    pub(crate) fn peers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.peers.iter().map(|(fingerprint, label)| (fingerprint.as_str(), label.as_str()))
    }

    pub(crate) fn enroll(&mut self, fingerprint: &str, name: String) -> Result<()> {
        let fingerprint = fingerprint.trim().to_ascii_lowercase();
        ensure!(fingerprint.len() == 64 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()), "Expected a complete SHA-256 fingerprint");
        ensure!(!name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control), "Invalid device label");
        ensure!(self.peers.len() < MAX_PEERS || self.peers.contains_key(&fingerprint), "Trusted device list is full");
        self.peers.insert(fingerprint, name);
        Ok(())
    }

    pub(crate) fn revoke(&mut self, fingerprint: &str) {
        self.peers.remove(fingerprint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_profile_round_trip_and_revocation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("profile.dpapi");
        let mut profile = load_at(&path)?;
        let peer = "a".repeat(64);
        profile.enroll(&peer, "My other computer".into())?;
        profile.destination = Some(dir.path().into());
        profile.remember(dir.path().join("sample.txt"));
        write_at(&path, &profile)?;
        let mut profile = load_at(&path)?;
        assert_eq!(profile.history.len(), 1);
        assert!(profile.trusted(Some(&peer)));
        assert!(!profile.trusted(Some("My other computer")));
        assert!(!profile.trusted(None));
        profile.revoke(&peer);
        write_at(&path, &profile)?;
        assert!(!load_at(&path)?.trusted(Some(&peer)));
        Ok(())
    }
}
