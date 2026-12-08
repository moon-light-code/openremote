use std::fs;
use std::path::{Path, PathBuf};

use openremote_discovery::{DeviceManagementStore, DiscoveryServerProfile, PlatformKind};
use openremote_identity::{
    load_sealed_envelope, save_sealed_envelope, IdentityKeypair, KeyStore, SealingBackend,
    WindowsDpapiKeyStore,
};
use openremote_networking::TurnServerConfig;
use openremote_security::PasswordManager;
use serde::{Deserialize, Serialize};

/// Persisted OpenRemote desktop application settings.
/// Note: No developer-controlled server is hardcoded; users supply any external endpoints.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppSettings {
    pub device_name: String,
    pub theme: String,
    pub enable_mdns: bool,
    pub enable_dht: bool,
    pub bootstrap_peers: Vec<String>,
    pub discovery_servers: Vec<DiscoveryServerProfile>,
    pub signaling_url: String,
    pub stun_servers: Vec<String>,
    pub turn_servers: Vec<TurnServerConfig>,
    pub allow_relay_fallback: bool,
    pub run_in_background: bool,
    pub unattended_access_enabled: bool,
    pub unattended_password_hash: Option<String>,
    pub default_quality: String,
    pub audio_enabled: bool,
    pub audio_quality: String,
    pub download_dir: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".into());
        let dl = dirs::download_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .to_string_lossy()
            .to_string();
        Self {
            device_name: host,
            theme: "dark".into(),
            enable_mdns: true,
            enable_dht: true,
            bootstrap_peers: Vec::new(),
            discovery_servers: Vec::new(),
            signaling_url: String::new(),
            stun_servers: Vec::new(),
            turn_servers: Vec::new(),
            allow_relay_fallback: false,
            run_in_background: true,
            unattended_access_enabled: false,
            unattended_password_hash: None,
            default_quality: "Auto".into(),
            audio_enabled: true,
            audio_quality: "BalancedAdpcm".into(),
            download_dir: dl,
        }
    }
}

pub fn app_data_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("OpenRemote")
}

pub fn load_or_create_identity(data_dir: &Path) -> Result<(IdentityKeypair, String), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create config dir failed: {e}"))?;
    let id_path = data_dir.join("identity.sealed.json");

    #[cfg(windows)]
    let dpapi = WindowsDpapiKeyStore::new("openremote-desktop-identity");

    if id_path.exists() {
        let env = load_sealed_envelope(&id_path)
            .map_err(|e| format!("failed reading sealed identity: {e}"))?;
        #[cfg(windows)]
        if env.backend == SealingBackend::WindowsDpapi {
            let seed = dpapi
                .unseal_seed(&env)
                .map_err(|e| format!("Windows DPAPI unseal failed: {e}"))?;
            return Ok((IdentityKeypair::from_seed(*seed, 1), "Windows DPAPI".into()));
        }
        return Err("unsupported keystore sealing backend on this platform".into());
    }

    let kp = IdentityKeypair::generate();
    #[cfg(windows)]
    {
        let env = dpapi
            .seal_seed(&kp.seed_bytes())
            .map_err(|e| format!("Windows DPAPI seal failed: {e}"))?;
        save_sealed_envelope(&id_path, &env)
            .map_err(|e| format!("save sealed identity failed: {e}"))?;
        Ok((kp, "Windows DPAPI".into()))
    }
    #[cfg(not(windows))]
    {
        Err("non-Windows keystore sealing requires passphrase configuration".into())
    }
}

pub fn load_settings(data_dir: &Path) -> AppSettings {
    let path = data_dir.join("settings.json");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<AppSettings>(&raw) {
            return parsed;
        }
    }
    AppSettings::default()
}

pub fn save_settings(data_dir: &Path, settings: &AppSettings) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create config dir failed: {e}"))?;
    let json =
        serde_json::to_string_pretty(settings).map_err(|e| format!("serialize settings: {e}"))?;
    fs::write(data_dir.join("settings.json"), json)
        .map_err(|e| format!("write settings failed: {e}"))
}

pub fn load_device_store(data_dir: &Path) -> DeviceManagementStore {
    let path = data_dir.join("devices.json");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<DeviceManagementStore>(&raw) {
            return parsed;
        }
    }
    DeviceManagementStore::default()
}

pub fn save_device_store(data_dir: &Path, store: &DeviceManagementStore) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create config dir failed: {e}"))?;
    let json = serde_json::to_string_pretty(store)
        .map_err(|e| format!("serialize device store: {e}"))?;
    fs::write(data_dir.join("devices.json"), json)
        .map_err(|e| format!("write devices failed: {e}"))
}

pub fn set_unattended_password(
    settings: &mut AppSettings,
    enabled: bool,
    new_password: Option<&str>,
) -> Result<(), String> {
    if let Some(pw) = new_password {
        if pw.len() < 10 {
            return Err("Unattended access password must be at least 10 characters".into());
        }
        let hashed = PasswordManager::hash_password(pw)
            .map_err(|e| format!("Argon2id hash failed: {e}"))?;
        settings.unattended_password_hash = Some(hashed);
    }
    if enabled && settings.unattended_password_hash.is_none() {
        return Err("Configure an unattended password before enabling unattended access".into());
    }
    settings.unattended_access_enabled = enabled;
    Ok(())
}

/// Generates explicit Windows Service registration command for administrators who want
/// unattended hosting across lock/UAC screens (`disabled by default`).
pub fn windows_service_install_command(exe_path: &str) -> String {
    format!(
        "sc.exe create OpenRemoteHost binPath= \"\\\"{exe_path}\\\" --headless-host\" \
         start= demand DisplayName= \"OpenRemote Host Service\""
    )
}

pub fn local_platform() -> PlatformKind {
    PlatformKind::Windows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unattended_access_is_disabled_by_default_and_hashes_with_argon2id() {
        let mut settings = AppSettings::default();
        assert!(!settings.unattended_access_enabled);
        assert!(!settings.allow_relay_fallback);
        assert!(settings.discovery_servers.is_empty());
        assert!(settings.turn_servers.is_empty());

        assert!(set_unattended_password(&mut settings, true, None).is_err());
        assert!(set_unattended_password(&mut settings, true, Some("short")).is_err());

        set_unattended_password(&mut settings, true, Some("StrongOpenRemote#2026")).unwrap();
        assert!(settings.unattended_access_enabled);
        let hash = settings.unattended_password_hash.as_deref().unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(PasswordManager::verify_password("StrongOpenRemote#2026", hash).unwrap());
    }
}
