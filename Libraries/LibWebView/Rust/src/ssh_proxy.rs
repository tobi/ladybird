/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! In-process SSH -> SOCKS5 dynamic port forwarding (`socks5h+ssh://` and `socks5+ssh://`), plus Ladybird's own
//! post-quantum SSH identity (`ssh-mldsa44-ed25519`) and in-process password-based key enrollment.
//!
//! Uses `russh` (pure Rust async SSH 2.0 with ML-KEM-768+X25519 post-quantum KEX and ML-DSA-44+Ed25519 hybrid
//! post-quantum keys) and `ssh2-config` (OpenSSH `~/.ssh/config` parser) so the browser Hub can open SSH tunnels,
//! expose a loopback-only RFC 1928 SOCKS5 listener to sandboxed `RequestServer` processes, and enroll Ladybird's
//! public key onto remote servers without spawning an external `ssh` binary.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use russh::client::{self, AuthResult, Config as SshClientConfig, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
#[cfg(unix)]
use russh::keys::agent::client::AgentClient;
use russh::keys::known_hosts::{check_known_hosts, learn_known_hosts};
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData, MlDsa44Ed25519Keypair};
use russh::keys::ssh_key::{HashAlg, LineEnding};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use serde_json::{Value, json};
use ssh2_config::{HostParams, HostQuery, ParseRule, SshConfig, StrictHostKeyChecking};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const MAX_JUMP_DEPTH: usize = 5;

const PQ_KEY_FILENAME: &str = "id_mldsa44_ed25519";
const FALLBACK_KEY_FILENAME: &str = "id_ed25519";

/// Which authentication source to use for an SSH proxy connection.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum AuthMode {
    /// Try Ladybird's PQ key, local system ssh-agent, Ladybird's Ed25519 fallback, and `~/.ssh/config` identity files.
    #[default]
    Auto,
    /// Authenticate exclusively via the local system `ssh-agent` (`SSH_AUTH_SOCK`).
    Agent,
    /// Authenticate exclusively via Ladybird's own managed keypair (PQ ML-DSA-44+Ed25519, with Ed25519 fallback).
    LadybirdKey,
    /// Uses a live password-authenticated tunnel opened via `proxy.ssh.connectPassword()` (never persisted).
    Password,
}

impl AuthMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "agent" => Ok(Self::Agent),
            "ladybird" | "ladybird-key" | "pq" => Ok(Self::LadybirdKey),
            "password" => Ok(Self::Password),
            other => Err(format!(
                "Unknown SSH auth mode '{other}' (expected auto, agent, ladybird, or password)"
            )),
        }
    }
}

/// Parsed `socks5h+ssh://` or `socks5+ssh://` proxy URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshProxySpec {
    pub resolve_hostnames: bool,
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub auth_mode: AuthMode,
}

impl SshProxySpec {
    /// Returns true if `url` begins with `socks5h+ssh://` or `socks5+ssh://` (case-insensitive).
    pub fn has_ssh_proxy_scheme(url: &str) -> bool {
        let trimmed = url.trim();
        let Some((scheme, _)) = trimmed.split_once("://") else {
            return false;
        };
        scheme.eq_ignore_ascii_case("socks5h+ssh") || scheme.eq_ignore_ascii_case("socks5+ssh")
    }

    /// Parses `socks5h+ssh://[user@]host[:port][?auth=auto|agent|ladybird]` or `socks5+ssh://...`.
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        let Some((scheme, rest)) = trimmed.split_once("://") else {
            return Err("Missing scheme in SSH proxy URL".to_owned());
        };
        let resolve_hostnames = if scheme.eq_ignore_ascii_case("socks5h+ssh") {
            true
        } else if scheme.eq_ignore_ascii_case("socks5+ssh") {
            false
        } else {
            return Err(format!("Unsupported SSH proxy scheme '{scheme}'"));
        };

        let (before_query, query) = match rest.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (rest, None),
        };
        let authority = before_query.split('/').next().unwrap_or(before_query);
        if authority.is_empty() {
            return Err("Missing host in SSH proxy URL".to_owned());
        }

        let mut auth_mode = AuthMode::Auto;
        if let Some(query) = query {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                if let Some((key, value)) = pair.split_once('=')
                    && key.eq_ignore_ascii_case("auth")
                {
                    auth_mode = AuthMode::parse(value)?;
                }
            }
        }

        let (user, host_port) = match authority.rsplit_once('@') {
            Some((u, hp)) => {
                if u.is_empty() || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err("Invalid username in SSH proxy URL".to_owned());
                }
                (Some(u.to_owned()), hp)
            }
            None => (None, authority),
        };

        let (host, port) = parse_host_and_optional_port(host_port)?;
        validate_host_name(&host)?;

        Ok(Self {
            resolve_hostnames,
            user,
            host,
            port,
            auth_mode,
        })
    }

    /// Canonical tunnel identity (independent of `socks5h` vs `socks5` since our SOCKS5 listener handles both).
    pub fn tunnel_key(&self) -> TunnelKey {
        TunnelKey {
            user: self.user.clone(),
            host: self.host.clone(),
            port: self.port,
            auth_mode: self.auth_mode,
        }
    }

    /// Formats the resolved loopback SOCKS5 URL that `RequestServer` / libcurl connects to.
    pub fn resolved_loopback_url(&self, local_port: u16) -> String {
        let scheme = if self.resolve_hostnames { "socks5h" } else { "socks5" };
        format!("{scheme}://127.0.0.1:{local_port}")
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct TunnelKey {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub auth_mode: AuthMode,
}

fn validate_host_name(host: &str) -> Result<(), String> {
    if host.is_empty() || host.starts_with('-') || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("Invalid host '{host}' in SSH proxy URL"));
    }
    Ok(())
}

fn parse_host_and_optional_port(host_port: &str) -> Result<(String, Option<u16>), String> {
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((host, rest)) = after_open.split_once(']') else {
            return Err("Unclosed IPv6 bracket in SSH proxy URL".to_owned());
        };
        if rest.is_empty() {
            return Ok((host.to_owned(), None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err("Unexpected characters after IPv6 bracket in SSH proxy URL".to_owned());
        };
        let port = parse_nonzero_port(port_str)?;
        return Ok((host.to_owned(), Some(port)));
    }

    if let Some((host, port_str)) = host_port.rsplit_once(':')
        && !host.contains(':')
    {
        let port = parse_nonzero_port(port_str)?;
        return Ok((host.to_owned(), Some(port)));
    }

    Ok((host_port.to_owned(), None))
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, String> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("Invalid port '{port_str}' in SSH proxy URL"))?;
    if port == 0 {
        return Err("Port cannot be 0 in SSH proxy URL".to_owned());
    }
    Ok(port)
}

/// Resolved connection parameters for one SSH hop, merged from URL overrides and `~/.ssh/config`.
#[derive(Clone, Debug)]
struct ResolvedHop {
    alias: String,
    hostname: String,
    port: u16,
    user: String,
    identity_files: Vec<PathBuf>,
    identities_only: bool,
    proxy_jump: Vec<String>,
    strict_host_key_checking: StrictHostKeyChecking,
    keepalive_interval: Duration,
    connect_timeout: Duration,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn ladybird_ssh_dir() -> Result<PathBuf, String> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("Ladybird").join("ssh"));
    }
    let home = home_dir().ok_or_else(|| "Could not determine home directory for Ladybird SSH keys".to_owned())?;
    Ok(home.join(".config").join("Ladybird").join("ssh"))
}

fn current_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_owned())
}

/// Ladybird's own managed SSH keypairs: primary post-quantum hybrid `ssh-mldsa44-ed25519` and fallback `ssh-ed25519`.
pub struct LadybirdKeys {
    pub pq_key: PrivateKey,
    pub fallback_key: PrivateKey,
}

fn write_keypair_files(dir: &Path, filename: &str, key: &PrivateKey) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("Failed creating {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }

    let priv_path = dir.join(filename);
    let pub_path = dir.join(format!("{filename}.pub"));

    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("Failed encoding SSH private key: {e}"))?;
    let pub_openssh = key
        .public_key()
        .to_openssh()
        .map_err(|e| format!("Failed encoding SSH public key: {e}"))?;

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&priv_path)
            .map_err(|e| format!("Failed writing {}: {e}", priv_path.display()))?;
        file.write_all(pem.as_bytes())
            .map_err(|e| format!("Failed writing {}: {e}", priv_path.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&priv_path, pem.as_bytes()).map_err(|e| format!("Failed writing {}: {e}", priv_path.display()))?;
    }

    fs::write(&pub_path, format!("{pub_openssh}\n"))
        .map_err(|e| format!("Failed writing {}: {e}", pub_path.display()))?;
    Ok(())
}

fn load_or_generate_pq_key(dir: &Path) -> Result<PrivateKey, String> {
    let path = dir.join(PQ_KEY_FILENAME);
    if path.exists() {
        return load_secret_key(&path, None)
            .map_err(|e| format!("Failed loading Ladybird PQ key {}: {e}", path.display()));
    }
    let mut seed = [0u8; 64];
    libcrypto_rust::fill_with_random(&mut seed)
        .map_err(|e| format!("CSPRNG failed generating Ladybird PQ key: {e:?}"))?;
    let keypair = MlDsa44Ed25519Keypair::from_seed(&seed)
        .map_err(|e| format!("Failed generating ML-DSA-44+Ed25519 keypair: {e}"))?;
    let key = PrivateKey::new(KeypairData::MlDsa44Ed25519(keypair), "ladybird-pq")
        .map_err(|e| format!("Failed wrapping Ladybird PQ private key: {e}"))?;
    write_keypair_files(dir, PQ_KEY_FILENAME, &key)?;
    Ok(key)
}

fn load_or_generate_fallback_key(dir: &Path) -> Result<PrivateKey, String> {
    let path = dir.join(FALLBACK_KEY_FILENAME);
    if path.exists() {
        return load_secret_key(&path, None)
            .map_err(|e| format!("Failed loading Ladybird fallback key {}: {e}", path.display()));
    }
    let mut seed = [0u8; 32];
    libcrypto_rust::fill_with_random(&mut seed)
        .map_err(|e| format!("CSPRNG failed generating Ladybird Ed25519 key: {e:?}"))?;
    let keypair = Ed25519Keypair::from_seed(&seed);
    let key = PrivateKey::new(KeypairData::Ed25519(keypair), "ladybird-ed25519")
        .map_err(|e| format!("Failed wrapping Ladybird Ed25519 private key: {e}"))?;
    write_keypair_files(dir, FALLBACK_KEY_FILENAME, &key)?;
    Ok(key)
}

/// Ensures Ladybird's own post-quantum (`ssh-mldsa44-ed25519`) and fallback (`ssh-ed25519`) SSH keys exist on disk.
pub fn ensure_ladybird_keys() -> Result<LadybirdKeys, String> {
    let dir = ladybird_ssh_dir()?;
    ensure_ladybird_keys_in(&dir)
}

fn ensure_ladybird_keys_in(dir: &Path) -> Result<LadybirdKeys, String> {
    let pq_key = load_or_generate_pq_key(dir)?;
    let fallback_key = load_or_generate_fallback_key(dir)?;
    Ok(LadybirdKeys { pq_key, fallback_key })
}

/// Returns JSON describing Ladybird's post-quantum public key (and Ed25519 fallback).
pub fn ladybird_public_key_info() -> Result<Value, String> {
    let keys = ensure_ladybird_keys()?;
    let pq_pub = keys.pq_key.public_key();
    let pq_line = pq_pub
        .to_openssh()
        .map_err(|e| format!("Failed formatting PQ public key: {e}"))?;
    let pq_fp = pq_pub.fingerprint(HashAlg::Sha256).to_string();

    let fb_pub = keys.fallback_key.public_key();
    let fb_line = fb_pub
        .to_openssh()
        .map_err(|e| format!("Failed formatting Ed25519 public key: {e}"))?;
    let fb_fp = fb_pub.fingerprint(HashAlg::Sha256).to_string();

    Ok(json!({
        "algorithm": pq_pub.algorithm().as_str(),
        "publicKey": pq_line,
        "fingerprint": pq_fp,
        "kex": "mlkem768x25519-sha256",
        "fallbackAlgorithm": fb_pub.algorithm().as_str(),
        "fallbackPublicKey": fb_line,
        "fallbackFingerprint": fb_fp,
    }))
}

fn load_ssh_config() -> SshConfig {
    let mut paths = Vec::new();
    if let Some(home) = home_dir() {
        paths.push(home.join(".ssh").join("config"));
    }
    #[cfg(unix)]
    paths.push(PathBuf::from("/etc/ssh/ssh_config"));

    for path in paths {
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let mut reader = BufReader::new(file);
        if let Ok(config) = SshConfig::default().parse(&mut reader, ParseRule::ALLOW_UNKNOWN_FIELDS) {
            return config;
        }
    }
    SshConfig::default()
}

/// Lists concrete `Host` aliases declared in `~/.ssh/config` along with their resolved `hostName`, `user`, and `port`.
pub fn list_ssh_config_hosts() -> Value {
    let Some(home) = home_dir() else {
        return json!([]);
    };
    let config_path = home.join(".ssh").join("config");
    let Ok(file) = File::open(&config_path) else {
        return json!([]);
    };

    let mut aliases = Vec::new();
    let mut seen = HashSet::new();
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("host") {
            continue;
        }
        for token in parts {
            if token.starts_with('#') {
                break;
            }
            if token.contains('*') || token.contains('?') || token.starts_with('!') || token.starts_with('-') {
                continue;
            }
            if seen.insert(token.to_owned()) {
                aliases.push(token.to_owned());
            }
        }
    }

    let config = load_ssh_config();
    let hosts: Vec<Value> = aliases
        .into_iter()
        .map(|alias| {
            let hop = resolve_hop(&config, &alias, None, None);
            json!({
                "alias": hop.alias,
                "hostName": hop.hostname,
                "user": hop.user,
                "port": hop.port,
            })
        })
        .collect();
    Value::Array(hosts)
}

fn expand_ssh_path(path: &Path, user: &str, hostname: &str, alias: &str, port: u16) -> PathBuf {
    let raw = path.to_string_lossy();
    let expanded_tilde = if let Some(rest) = raw.strip_prefix("~/") {
        home_dir().map_or_else(
            || raw.to_string(),
            |home| home.join(rest).to_string_lossy().into_owned(),
        )
    } else if raw == "~" {
        home_dir().map_or_else(|| raw.to_string(), |home| home.to_string_lossy().into_owned())
    } else {
        raw.into_owned()
    };

    let mut out = String::with_capacity(expanded_tilde.len());
    let mut chars = expanded_tilde.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('r') => out.push_str(user),
                Some('h') => out.push_str(hostname),
                Some('n') => out.push_str(alias),
                Some('p') => out.push_str(&port.to_string()),
                Some('d') => {
                    if let Some(home) = home_dir() {
                        out.push_str(&home.to_string_lossy());
                    }
                }
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    PathBuf::from(out)
}

fn resolve_hop(
    config: &SshConfig,
    alias: &str,
    user_override: Option<&str>,
    port_override: Option<u16>,
) -> ResolvedHop {
    let local_user = current_username();
    let mut query = HostQuery::new(alias).local_user(local_user.as_str());
    if let Some(user) = user_override {
        query = query.user(user);
    }
    let params: HostParams = config.query_with(&query);

    let hostname = params.host_name.clone().unwrap_or_else(|| alias.to_owned());
    let port = port_override.or(params.port).unwrap_or(22);
    let user = user_override
        .map(str::to_owned)
        .or_else(|| params.user.clone())
        .unwrap_or(local_user);

    let identities_only = params.identities_only.unwrap_or(false);
    let mut identity_files: Vec<PathBuf> = params
        .identity_file
        .unwrap_or_default()
        .into_iter()
        .map(|p| expand_ssh_path(&p, &user, &hostname, alias, port))
        .collect();

    if (!identities_only || identity_files.is_empty())
        && let Some(home) = home_dir()
    {
        let ssh_dir = home.join(".ssh");
        for default_key in ["id_mldsa44_ed25519", "id_ed25519", "id_ecdsa", "id_rsa"] {
            let candidate = ssh_dir.join(default_key);
            if !identity_files.contains(&candidate) {
                identity_files.push(candidate);
            }
        }
    }

    let proxy_jump = params
        .proxy_jump
        .unwrap_or_default()
        .into_iter()
        .filter(|entry| !entry.is_empty() && !entry.eq_ignore_ascii_case("none"))
        .collect();

    ResolvedHop {
        alias: alias.to_owned(),
        hostname,
        port,
        user,
        identity_files,
        identities_only,
        proxy_jump,
        strict_host_key_checking: params.strict_host_key_checking.unwrap_or(StrictHostKeyChecking::Yes),
        keepalive_interval: params.server_alive_interval.unwrap_or(DEFAULT_KEEPALIVE_INTERVAL),
        connect_timeout: params.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT),
    }
}

/// Parses a `ProxyJump` hop string of the form `[user@]host[:port]`.
fn parse_jump_entry(entry: &str) -> Result<(Option<String>, String, Option<u16>), String> {
    let trimmed = entry.trim();
    let (user, host_port) = match trimmed.rsplit_once('@') {
        Some((u, hp)) if !u.is_empty() => (Some(u.to_owned()), hp),
        _ => (None, trimmed),
    };
    let (host, port) = parse_host_and_optional_port(host_port)?;
    if host.is_empty() {
        return Err(format!("Invalid ProxyJump host '{entry}'"));
    }
    Ok((user, host, port))
}

#[derive(Clone, Debug)]
struct ObservedHostKey {
    algorithm: String,
    fingerprint: String,
    unknown: bool,
}

#[derive(Clone)]
struct SshClientHandler {
    alias: String,
    hostname: String,
    port: u16,
    strict_host_key_checking: StrictHostKeyChecking,
    host_key_error: Arc<Mutex<Option<String>>>,
    observed_host_key: Arc<Mutex<Option<ObservedHostKey>>>,
}

impl SshClientHandler {
    fn verify_key(&self, server_public_key: &PublicKeyOrCertificate) -> bool {
        let pubkey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(_) => {
                *self.host_key_error.lock().expect("poisoned") =
                    Some("OpenSSH host certificates are not supported in this prototype".to_owned());
                return false;
            }
        };

        let key_type = pubkey.algorithm().as_str().to_owned();
        let fingerprint = pubkey.fingerprint(HashAlg::Sha256).to_string();

        if matches!(self.strict_host_key_checking, StrictHostKeyChecking::No) {
            *self.observed_host_key.lock().expect("poisoned") = Some(ObservedHostKey {
                algorithm: key_type,
                fingerprint,
                unknown: false,
            });
            return true;
        }

        let check_target = |host: &str| check_known_hosts(host, self.port, pubkey);

        let result = match check_target(&self.hostname) {
            Ok(true) => Ok(true),
            Ok(false) if self.alias != self.hostname => check_target(&self.alias),
            other => other,
        };

        match result {
            Ok(true) => {
                *self.observed_host_key.lock().expect("poisoned") = Some(ObservedHostKey {
                    algorithm: key_type,
                    fingerprint,
                    unknown: false,
                });
                true
            }
            Ok(false) => {
                if matches!(self.strict_host_key_checking, StrictHostKeyChecking::AcceptNew) {
                    if let Err(err) = learn_known_hosts(&self.hostname, self.port, pubkey) {
                        *self.host_key_error.lock().expect("poisoned") = Some(format!(
                            "Could not record host key for {}:{}: {err}",
                            self.hostname, self.port
                        ));
                        return false;
                    }
                    *self.observed_host_key.lock().expect("poisoned") = Some(ObservedHostKey {
                        algorithm: key_type,
                        fingerprint,
                        unknown: false,
                    });
                    true
                } else {
                    *self.observed_host_key.lock().expect("poisoned") = Some(ObservedHostKey {
                        algorithm: key_type,
                        fingerprint: fingerprint.clone(),
                        unknown: true,
                    });
                    *self.host_key_error.lock().expect("poisoned") = Some(format!(
                        "Host key for {}:{} ({fingerprint}) is not in ~/.ssh/known_hosts",
                        self.hostname, self.port
                    ));
                    false
                }
            }
            Err(err) => {
                *self.host_key_error.lock().expect("poisoned") = Some(format!(
                    "Host key verification failed for {}:{}: {err}",
                    self.hostname, self.port
                ));
                false
            }
        }
    }
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, server_public_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(self.verify_key(server_public_key))
    }
}

async fn try_ladybird_keys(
    session: &mut Handle<SshClientHandler>,
    user: &str,
    tried: &mut Vec<String>,
) -> Option<&'static str> {
    let Ok(keys) = ensure_ladybird_keys() else {
        return None;
    };

    tried.push("ladybird-pq (ssh-mldsa44-ed25519)".to_owned());
    let pq_key = PrivateKeyWithHashAlg::new(Arc::new(keys.pq_key), None);
    if let Ok(AuthResult::Success) = session.authenticate_publickey(user, pq_key).await {
        return Some("ssh-mldsa44-ed25519");
    }

    tried.push("ladybird-fallback (ssh-ed25519)".to_owned());
    let fb_key = PrivateKeyWithHashAlg::new(Arc::new(keys.fallback_key), None);
    if let Ok(AuthResult::Success) = session.authenticate_publickey(user, fb_key).await {
        return Some("ssh-ed25519");
    }

    None
}

#[cfg(unix)]
async fn try_ssh_agent(
    session: &mut Handle<SshClientHandler>,
    hop: &ResolvedHop,
    rsa_hash: Option<HashAlg>,
    respect_identities_only: bool,
    tried: &mut Vec<String>,
) -> Option<String> {
    let Ok(mut agent) = AgentClient::connect_env().await else {
        tried.push("ssh-agent (unavailable: SSH_AUTH_SOCK not reachable)".to_owned());
        return None;
    };
    let Ok(identities) = agent.request_identities().await else {
        tried.push("ssh-agent (could not list identities)".to_owned());
        return None;
    };
    if identities.is_empty() {
        tried.push("ssh-agent (no identities loaded)".to_owned());
        return None;
    }

    let allowed_keys: Vec<russh::keys::PublicKey> = if respect_identities_only && hop.identities_only {
        hop.identity_files
            .iter()
            .filter_map(|p| {
                let pub_path = PathBuf::from(format!("{}.pub", p.display()));
                russh::keys::load_public_key(&pub_path).ok()
            })
            .collect()
    } else {
        Vec::new()
    };

    for identity in identities {
        match identity {
            AgentIdentity::PublicKey { key, .. } => {
                if respect_identities_only
                    && hop.identities_only
                    && !allowed_keys.iter().any(|k| k.key_data() == key.key_data())
                {
                    continue;
                }
                let alg_name = key.algorithm().as_str().to_owned();
                let hash_alg = if key.algorithm().is_rsa() { rsa_hash } else { None };
                tried.push(format!("ssh-agent ({alg_name})"));
                if let Ok(AuthResult::Success) = session
                    .authenticate_publickey_with(hop.user.as_str(), key, hash_alg, &mut agent)
                    .await
                {
                    return Some(format!("ssh-agent ({alg_name})"));
                }
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let key = russh::keys::PublicKey::new(certificate.public_key().clone(), "");
                if respect_identities_only
                    && hop.identities_only
                    && !allowed_keys.iter().any(|k| k.key_data() == key.key_data())
                {
                    continue;
                }
                let alg_name = key.algorithm().as_str().to_owned();
                let hash_alg = if key.algorithm().is_rsa() { rsa_hash } else { None };
                tried.push(format!("ssh-agent-cert ({alg_name})"));
                if let Ok(AuthResult::Success) = session
                    .authenticate_publickey_with(hop.user.as_str(), key, hash_alg, &mut agent)
                    .await
                {
                    return Some(format!("ssh-agent-cert ({alg_name})"));
                }
            }
        }
    }
    None
}

async fn try_identity_files(
    session: &mut Handle<SshClientHandler>,
    hop: &ResolvedHop,
    rsa_hash: Option<HashAlg>,
    tried: &mut Vec<String>,
) -> Option<String> {
    for key_path in &hop.identity_files {
        if !key_path.exists() {
            continue;
        }
        let Ok(secret_key) = load_secret_key(key_path, None) else {
            tried.push(format!("{} (encrypted or unreadable)", key_path.display()));
            continue;
        };
        let alg_name = secret_key.algorithm().as_str().to_owned();
        let hash_alg = if secret_key.algorithm().is_rsa() {
            rsa_hash
        } else {
            None
        };
        tried.push(key_path.display().to_string());
        let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(secret_key), hash_alg);
        if let Ok(AuthResult::Success) = session.authenticate_publickey(hop.user.as_str(), key_with_alg).await {
            return Some(format!("{} ({alg_name})", key_path.display()));
        }
    }
    None
}

async fn authenticate_session(
    session: &mut Handle<SshClientHandler>,
    hop: &ResolvedHop,
    auth_mode: AuthMode,
) -> Result<String, String> {
    let rsa_hash = session
        .best_supported_rsa_hash()
        .await
        .map_err(|e| format!("Failed negotiating SSH signature algorithms: {e}"))?
        .flatten();

    let mut tried = Vec::new();

    match auth_mode {
        AuthMode::LadybirdKey => {
            if let Some(used) = try_ladybird_keys(session, hop.user.as_str(), &mut tried).await {
                return Ok(used.to_owned());
            }
        }
        AuthMode::Password => {
            return Err("Password tunnel is not active — authenticate with password first".to_owned());
        }
        AuthMode::Agent => {
            // 1. Try SSH "none" auth (used by Tailscale SSH and similar network-authenticated servers).
            if let Ok(AuthResult::Success) = session.authenticate_none(hop.user.as_str()).await {
                return Ok("none (e.g. Tailscale SSH)".to_owned());
            }
            // 2. Try local system ssh-agent (SSH_AUTH_SOCK).
            #[cfg(unix)]
            if let Some(used) = try_ssh_agent(session, hop, rsa_hash, false, &mut tried).await {
                return Ok(used);
            }
            // 3. Fall back to local `~/.ssh/` key files configured for this host or standard defaults.
            if let Some(used) = try_identity_files(session, hop, rsa_hash, &mut tried).await {
                return Ok(used);
            }
        }
        AuthMode::Auto => {
            // 1. Try SSH "none" auth (Tailscale SSH).
            if let Ok(AuthResult::Success) = session.authenticate_none(hop.user.as_str()).await {
                return Ok("none (e.g. Tailscale SSH)".to_owned());
            }
            // 2. Try local system ssh-agent first (respecting IdentitiesOnly when set in ~/.ssh/config).
            #[cfg(unix)]
            if let Some(used) = try_ssh_agent(session, hop, rsa_hash, true, &mut tried).await {
                return Ok(used);
            }
            // 3. Try Ladybird's own post-quantum key (and fallback Ed25519 key).
            if let Some(used) = try_ladybird_keys(session, hop.user.as_str(), &mut tried).await {
                return Ok(used.to_owned());
            }
            // 4. Try unencrypted OpenSSH private key files from `~/.ssh/config` (`IdentityFile`) and defaults.
            if let Some(used) = try_identity_files(session, hop, rsa_hash, &mut tried).await {
                return Ok(used);
            }
        }
    }

    Err(format!(
        "SSH authentication failed for {}@{}:{} (tried: {})",
        hop.user,
        hop.hostname,
        hop.port,
        if tried.is_empty() {
            "no compatible keys found".to_owned()
        } else {
            tried.join(", ")
        }
    ))
}

async fn authenticate_with_password(
    session: &mut Handle<SshClientHandler>,
    user: &str,
    password: &str,
) -> Result<(), String> {
    match session.authenticate_password(user, password).await {
        Ok(AuthResult::Success) => return Ok(()),
        Ok(AuthResult::Failure { .. }) | Err(_) => {}
    }

    // Fallback for servers configured with PAM `keyboard-interactive` instead of plain `password`.
    let kbd = session
        .authenticate_keyboard_interactive_start(user, None)
        .await
        .map_err(|e| format!("Password authentication failed: {e}"))?;

    match kbd {
        KeyboardInteractiveAuthResponse::Success => Ok(()),
        KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
            let responses = vec![password.to_owned(); prompts.len()];
            match session.authenticate_keyboard_interactive_respond(responses).await {
                Ok(KeyboardInteractiveAuthResponse::Success) => Ok(()),
                Ok(_) => Err("SSH password authentication was rejected by the server".to_owned()),
                Err(e) => Err(format!("SSH keyboard-interactive authentication failed: {e}")),
            }
        }
        KeyboardInteractiveAuthResponse::Failure { .. } => {
            Err("SSH password authentication was rejected by the server".to_owned())
        }
    }
}

async fn run_remote_command(session: &Handle<SshClientHandler>, command: &str) -> Result<(u32, String), String> {
    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| format!("Failed opening SSH exec session: {e}"))?;
    channel
        .exec(true, command)
        .await
        .map_err(|e| format!("Failed executing remote command: {e}"))?;

    let mut output = Vec::new();
    let mut exit_status = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                if output.len() < 8192 {
                    output.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status: code } => {
                exit_status = Some(code);
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }

    let text = String::from_utf8_lossy(&output).trim().to_owned();
    Ok((exit_status.unwrap_or(0), text))
}

fn build_authorized_keys_install_command(public_keys: &[String]) -> Result<String, String> {
    let mut script = String::from(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys",
    );
    for key in public_keys {
        if key.contains('\n') || key.contains('\r') || key.contains('\'') {
            return Err("Refusing to install malformed public key".to_owned());
        }
        script.push_str(&format!(
            " && (grep -qxF '{key}' ~/.ssh/authorized_keys || printf '%s\\n' '{key}' >> ~/.ssh/authorized_keys)"
        ));
    }
    Ok(script)
}

async fn connect_raw_session(
    hop: &ResolvedHop,
    strict_override: Option<StrictHostKeyChecking>,
    config: &SshConfig,
    depth: usize,
) -> Result<
    (
        Handle<SshClientHandler>,
        Vec<Handle<SshClientHandler>>,
        Option<ObservedHostKey>,
    ),
    ConnectFailure,
> {
    if depth > MAX_JUMP_DEPTH {
        return Err(ConnectFailure::Message(format!(
            "ProxyJump chain exceeded maximum depth of {MAX_JUMP_DEPTH}"
        )));
    }

    let mut client_config = SshClientConfig::default();
    client_config.nodelay = true;
    client_config.keepalive_interval = Some(hop.keepalive_interval);
    client_config.keepalive_max = 3;
    let client_config = Arc::new(client_config);

    let host_key_error = Arc::new(Mutex::new(None));
    let observed_host_key = Arc::new(Mutex::new(None));
    let handler = SshClientHandler {
        alias: hop.alias.clone(),
        hostname: hop.hostname.clone(),
        port: hop.port,
        strict_host_key_checking: strict_override.unwrap_or(hop.strict_host_key_checking),
        host_key_error: Arc::clone(&host_key_error),
        observed_host_key: Arc::clone(&observed_host_key),
    };

    let mut jump_handles = Vec::new();
    let connect_future = async {
        if let Some((last_jump, earlier_jumps)) = hop.proxy_jump.split_last() {
            let (jump_user, jump_host, jump_port) = parse_jump_entry(last_jump).map_err(ConnectFailure::Message)?;
            let (parent, mut ancestors, _) = Box::pin(connect_hop_chain(
                config,
                &jump_host,
                jump_user.as_deref(),
                jump_port,
                AuthMode::Auto,
                earlier_jumps,
                depth + 1,
            ))
            .await
            .map_err(ConnectFailure::Message)?;
            let channel = parent
                .channel_open_direct_tcpip(&hop.hostname, u32::from(hop.port), "127.0.0.1", 0)
                .await
                .map_err(|e| {
                    ConnectFailure::Message(format!(
                        "ProxyJump channel to {}:{} failed: {e}",
                        hop.hostname, hop.port
                    ))
                })?;
            let session = client::connect_stream(client_config, channel.into_stream(), handler)
                .await
                .map_err(|e| classify_connect_error(hop, &host_key_error, &observed_host_key, &e))?;
            jump_handles.append(&mut ancestors);
            jump_handles.push(parent);
            Ok(session)
        } else {
            let addr = (hop.hostname.as_str(), hop.port);
            client::connect(client_config, addr, handler)
                .await
                .map_err(|e| classify_connect_error(hop, &host_key_error, &observed_host_key, &e))
        }
    };

    let session = tokio::time::timeout(hop.connect_timeout, connect_future)
        .await
        .map_err(|_| {
            ConnectFailure::Message(format!(
                "Timed out connecting to SSH server {}:{} after {}s",
                hop.hostname,
                hop.port,
                hop.connect_timeout.as_secs()
            ))
        })??;

    let observed = observed_host_key.lock().expect("poisoned").clone();
    Ok((session, jump_handles, observed))
}

enum ConnectFailure {
    UnknownHostKey {
        host: String,
        port: u16,
        algorithm: String,
        fingerprint: String,
    },
    Message(String),
}

fn classify_connect_error(
    hop: &ResolvedHop,
    host_key_error: &Arc<Mutex<Option<String>>>,
    observed_host_key: &Arc<Mutex<Option<ObservedHostKey>>>,
    err: &russh::Error,
) -> ConnectFailure {
    if let Some(obs) = observed_host_key.lock().expect("poisoned").clone()
        && obs.unknown
    {
        return ConnectFailure::UnknownHostKey {
            host: hop.hostname.clone(),
            port: hop.port,
            algorithm: obs.algorithm,
            fingerprint: obs.fingerprint,
        };
    }
    if let Some(detail) = host_key_error.lock().expect("poisoned").clone() {
        return ConnectFailure::Message(detail);
    }
    ConnectFailure::Message(format!("SSH connection to {}:{} failed: {err}", hop.hostname, hop.port))
}

/// Connects and authenticates to a host. `via` has the jumps that lead to it when it is itself a jump of a longer
/// ProxyJump list. As in OpenSSH, they replace the ProxyJump of its own configuration.
async fn connect_hop_chain(
    config: &SshConfig,
    alias: &str,
    user_override: Option<&str>,
    port_override: Option<u16>,
    auth_mode: AuthMode,
    via: &[String],
    depth: usize,
) -> Result<(Handle<SshClientHandler>, Vec<Handle<SshClientHandler>>, String), String> {
    let mut hop = resolve_hop(config, alias, user_override, port_override);
    if !via.is_empty() {
        hop.proxy_jump = via.to_vec();
    }
    let (mut session, jump_handles, _) = connect_raw_session(&hop, None, config, depth)
        .await
        .map_err(|failure| match failure {
            ConnectFailure::UnknownHostKey {
                host,
                port,
                fingerprint,
                ..
            } => format!("Host key for {host}:{port} ({fingerprint}) is not in ~/.ssh/known_hosts"),
            ConnectFailure::Message(msg) => msg,
        })?;

    let auth_used = tokio::time::timeout(hop.connect_timeout, authenticate_session(&mut session, &hop, auth_mode))
        .await
        .map_err(|_| format!("Timed out authenticating to SSH proxy {}@{}", hop.user, hop.hostname))??;

    Ok((session, jump_handles, auth_used))
}

/// Runs an RFC 1928 SOCKS5 `CONNECT` handshake on `stream` and forwards data over an SSH `direct-tcpip` channel.
async fn serve_socks5_connection<H: client::Handler + 'static>(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    session: Arc<Handle<H>>,
) {
    let _ = stream.set_nodelay(true);

    // 1. Greeting: VER (1) | NMETHODS (1) | METHODS (NMETHODS)
    let mut header = [0u8; 2];
    if stream.read_exact(&mut header).await.is_err() || header[0] != 0x05 {
        return;
    }
    let nmethods = usize::from(header[1]);
    let mut methods = vec![0u8; nmethods];
    if stream.read_exact(&mut methods).await.is_err() {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return;
    }
    if stream.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    // 2. Request: VER (1) | CMD (1) | RSV (1) | ATYP (1) | DST.ADDR | DST.PORT (2)
    let mut req = [0u8; 4];
    if stream.read_exact(&mut req).await.is_err() || req[0] != 0x05 {
        return;
    }
    if req[1] != 0x01 {
        let _ = send_socks5_reply(&mut stream, 0x07).await;
        return;
    }

    let dest_host = match req[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            if stream.read_exact(&mut addr).await.is_err() {
                return;
            }
            Ipv4Addr::from(addr).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut domain = vec![0u8; usize::from(len[0])];
            if stream.read_exact(&mut domain).await.is_err() {
                return;
            }
            let Ok(domain) = String::from_utf8(domain) else {
                let _ = send_socks5_reply(&mut stream, 0x04).await;
                return;
            };
            domain
        }
        0x04 => {
            let mut addr = [0u8; 16];
            if stream.read_exact(&mut addr).await.is_err() {
                return;
            }
            Ipv6Addr::from(addr).to_string()
        }
        _ => {
            let _ = send_socks5_reply(&mut stream, 0x08).await;
            return;
        }
    };

    let mut port_bytes = [0u8; 2];
    if stream.read_exact(&mut port_bytes).await.is_err() {
        return;
    }
    let dest_port = u16::from_be_bytes(port_bytes);

    let Ok(channel) = session
        .channel_open_direct_tcpip(
            dest_host,
            u32::from(dest_port),
            peer_addr.ip().to_string(),
            u32::from(peer_addr.port()),
        )
        .await
    else {
        let _ = send_socks5_reply(&mut stream, 0x05).await;
        return;
    };

    if send_socks5_reply(&mut stream, 0x00).await.is_err() {
        return;
    }

    let mut ssh_stream = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut ssh_stream).await;
}

async fn send_socks5_reply(stream: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    stream
        .write_all(&[0x05, rep, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        .await
}

async fn spawn_socks5_listener<H: client::Handler + 'static>(
    session: Arc<Handle<H>>,
    jump_handles: Vec<Handle<H>>,
) -> Result<ActiveTunnel, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| format!("Failed binding local SOCKS5 listener: {e}"))?;
    let local_port = listener
        .local_addr()
        .map_err(|e| format!("Failed reading local SOCKS5 port: {e}"))?
        .port();

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let session_for_task = Arc::clone(&session);
    let is_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let is_closed_for_task = Arc::clone(&is_closed);

    let accept_task = tokio::spawn(async move {
        let mut child_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, peer_addr)) = accepted else {
                        break;
                    };
                    if session_for_task.is_closed() {
                        is_closed_for_task.store(true, std::sync::atomic::Ordering::Relaxed);
                        break;
                    }
                    let session_clone = Arc::clone(&session_for_task);
                    child_tasks.retain(|t| !t.is_finished());
                    child_tasks.push(tokio::spawn(async move {
                        serve_socks5_connection(stream, peer_addr, session_clone).await;
                    }));
                }
            }
        }
        for task in child_tasks {
            task.abort();
        }
        let _ = session_for_task.disconnect(Disconnect::ByApplication, "", "en").await;
        for jump in jump_handles {
            let _ = jump.disconnect(Disconnect::ByApplication, "", "en").await;
        }
        is_closed_for_task.store(true, std::sync::atomic::Ordering::Relaxed);
    });

    Ok(ActiveTunnel {
        local_port,
        shutdown_tx,
        accept_task,
        is_closed,
    })
}

struct ActiveTunnel {
    local_port: u16,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    is_closed: Arc<std::sync::atomic::AtomicBool>,
}

impl ActiveTunnel {
    fn is_alive(&self) -> bool {
        !self.is_closed.load(std::sync::atomic::Ordering::Relaxed) && !self.accept_task.is_finished()
    }

    fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
    }
}

struct SshTunnelManager {
    runtime: Runtime,
    tunnels: Mutex<HashMap<TunnelKey, ActiveTunnel>>,
}

impl SshTunnelManager {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("ladybird-ssh-proxy")
            .enable_all()
            .build()
            .expect("Failed creating Tokio runtime for SSH proxy");
        Self {
            runtime,
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    fn global() -> &'static Self {
        static MANAGER: OnceLock<SshTunnelManager> = OnceLock::new();
        MANAGER.get_or_init(Self::new)
    }

    fn resolve_url(&self, raw_url: &str) -> Result<String, String> {
        let spec = SshProxySpec::parse(raw_url)?;
        let key = spec.tunnel_key();

        {
            let mut tunnels = self.tunnels.lock().expect("poisoned");
            if let Some(existing) = tunnels.get(&key) {
                if existing.is_alive() {
                    return Ok(spec.resolved_loopback_url(existing.local_port));
                }
                if let Some(dead) = tunnels.remove(&key) {
                    dead.shutdown();
                }
            }
        }

        if spec.auth_mode == AuthMode::Password {
            return Err("Password-authenticated SSH tunnel is not connected; enter the password to connect".to_owned());
        }

        let ssh_config = load_ssh_config();
        let active = self.runtime.block_on(async {
            let (session, jump_handles, _) = connect_hop_chain(
                &ssh_config,
                &spec.host,
                spec.user.as_deref(),
                spec.port,
                spec.auth_mode,
                &[],
                0,
            )
            .await?;
            spawn_socks5_listener(Arc::new(session), jump_handles).await
        })?;

        let local_port = active.local_port;
        let mut tunnels = self.tunnels.lock().expect("poisoned");
        if let Some(replaced) = tunnels.insert(key, active) {
            replaced.shutdown();
        }
        Ok(spec.resolved_loopback_url(local_port))
    }

    fn retain_only(&self, active_urls: &[&str]) {
        let keep: HashSet<TunnelKey> = active_urls
            .iter()
            .filter_map(|url| SshProxySpec::parse(url).ok().map(|spec| spec.tunnel_key()))
            .collect();
        let mut tunnels = self.tunnels.lock().expect("poisoned");
        let stale_keys: Vec<TunnelKey> = tunnels.keys().filter(|key| !keep.contains(*key)).cloned().collect();
        for key in stale_keys {
            if let Some(tunnel) = tunnels.remove(&key) {
                tunnel.shutdown();
            }
        }
    }

    fn stop_all(&self) {
        let mut tunnels = self.tunnels.lock().expect("poisoned");
        for (_, tunnel) in tunnels.drain() {
            tunnel.shutdown();
        }
    }

    fn probe_host(
        &self,
        host: &str,
        port: Option<u16>,
        user: Option<&str>,
        auth_mode: AuthMode,
        trust_host_key: bool,
    ) -> Result<Value, String> {
        validate_host_name(host)?;
        let ssh_config = load_ssh_config();
        let hop = resolve_hop(&ssh_config, host, user, port);
        let strict_override = trust_host_key.then_some(StrictHostKeyChecking::AcceptNew);

        self.runtime.block_on(async {
            let (mut session, jump_handles, observed) =
                match connect_raw_session(&hop, strict_override, &ssh_config, 0).await {
                    Ok(ok) => ok,
                    Err(ConnectFailure::UnknownHostKey {
                        host,
                        port,
                        algorithm,
                        fingerprint,
                    }) => {
                        return Ok(json!({
                            "ok": false,
                            "needsHostKeyTrust": true,
                            "host": host,
                            "port": port,
                            "hostKeyType": algorithm,
                            "hostKeyFingerprint": fingerprint,
                        }));
                    }
                    Err(ConnectFailure::Message(msg)) => return Err(msg),
                };

            let auth_used =
                tokio::time::timeout(hop.connect_timeout, authenticate_session(&mut session, &hop, auth_mode))
                    .await
                    .map_err(|_| format!("Timed out authenticating to {}@{}", hop.user, hop.hostname))??;

            let _ = session.disconnect(Disconnect::ByApplication, "", "en").await;
            for jump in jump_handles {
                let _ = jump.disconnect(Disconnect::ByApplication, "", "en").await;
            }

            Ok(json!({
                "ok": true,
                "authUsed": auth_used,
                "host": hop.hostname,
                "port": hop.port,
                "user": hop.user,
                "hostKeyType": observed.as_ref().map(|k| k.algorithm.as_str()).unwrap_or(""),
                "hostKeyFingerprint": observed.as_ref().map(|k| k.fingerprint.as_str()).unwrap_or(""),
            }))
        })
    }

    fn connect_with_password(
        &self,
        host: &str,
        port: Option<u16>,
        user: Option<&str>,
        password: &str,
        trust_host_key: bool,
    ) -> Result<Value, String> {
        validate_host_name(host)?;
        if password.is_empty() {
            return Err("Password must not be empty".to_owned());
        }
        let ssh_config = load_ssh_config();
        let hop = resolve_hop(&ssh_config, host, user, port);
        let strict_override = trust_host_key.then_some(StrictHostKeyChecking::AcceptNew);

        let outcome = self.runtime.block_on(async {
            let (mut session, jump_handles, observed) =
                match connect_raw_session(&hop, strict_override, &ssh_config, 0).await {
                    Ok(ok) => ok,
                    Err(ConnectFailure::UnknownHostKey {
                        host,
                        port,
                        algorithm,
                        fingerprint,
                    }) => {
                        return Ok(Err(json!({
                            "ok": false,
                            "needsHostKeyTrust": true,
                            "host": host,
                            "port": port,
                            "hostKeyType": algorithm,
                            "hostKeyFingerprint": fingerprint,
                        })));
                    }
                    Err(ConnectFailure::Message(msg)) => return Err(msg),
                };

            tokio::time::timeout(
                hop.connect_timeout,
                authenticate_with_password(&mut session, &hop.user, password),
            )
            .await
            .map_err(|_| {
                format!(
                    "Timed out authenticating with password to {}@{}",
                    hop.user, hop.hostname
                )
            })??;

            let active = spawn_socks5_listener(Arc::new(session), jump_handles).await?;
            Ok(Ok((active, observed)))
        })?;

        let (active, observed) = match outcome {
            Ok(pair) => pair,
            Err(tofu_json) => return Ok(tofu_json),
        };

        let key = TunnelKey {
            user: user.map(str::to_owned),
            host: host.to_owned(),
            port,
            auth_mode: AuthMode::Password,
        };
        let mut tunnels = self.tunnels.lock().expect("poisoned");
        if let Some(replaced) = tunnels.insert(key, active) {
            replaced.shutdown();
        }

        Ok(json!({
            "ok": true,
            "host": hop.hostname,
            "port": hop.port,
            "user": hop.user,
            "hostKeyType": observed.as_ref().map(|k| k.algorithm.as_str()).unwrap_or(""),
            "hostKeyFingerprint": observed.as_ref().map(|k| k.fingerprint.as_str()).unwrap_or(""),
        }))
    }

    fn enroll_ladybird_key(
        &self,
        host: &str,
        port: Option<u16>,
        user: Option<&str>,
        password: &str,
        trust_host_key: bool,
        include_fallback_key: bool,
    ) -> Result<Value, String> {
        validate_host_name(host)?;
        if password.is_empty() {
            return Err("Password must not be empty".to_owned());
        }

        let keys = ensure_ladybird_keys()?;
        let pq_pub_line = keys
            .pq_key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("Failed encoding Ladybird PQ public key: {e}"))?;
        let pq_fp = keys.pq_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let fb_pub_line = keys
            .fallback_key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("Failed encoding Ladybird fallback public key: {e}"))?;

        let mut keys_to_install = vec![pq_pub_line.clone()];
        if include_fallback_key {
            keys_to_install.push(fb_pub_line);
        }
        let install_cmd = build_authorized_keys_install_command(&keys_to_install)?;

        let ssh_config = load_ssh_config();
        let hop = resolve_hop(&ssh_config, host, user, port);
        let strict_override = trust_host_key.then_some(StrictHostKeyChecking::AcceptNew);

        self.runtime.block_on(async {
            // 1. Connect and authenticate with the one-time password.
            let (mut session, jump_handles, observed) =
                match connect_raw_session(&hop, strict_override, &ssh_config, 0).await {
                    Ok(ok) => ok,
                    Err(ConnectFailure::UnknownHostKey {
                        host,
                        port,
                        algorithm,
                        fingerprint,
                    }) => {
                        return Ok(json!({
                            "ok": false,
                            "needsHostKeyTrust": true,
                            "host": host,
                            "port": port,
                            "hostKeyType": algorithm,
                            "hostKeyFingerprint": fingerprint,
                        }));
                    }
                    Err(ConnectFailure::Message(msg)) => return Err(msg),
                };

            tokio::time::timeout(
                hop.connect_timeout,
                authenticate_with_password(&mut session, &hop.user, password),
            )
            .await
            .map_err(|_| {
                format!(
                    "Timed out authenticating with password to {}@{}",
                    hop.user, hop.hostname
                )
            })??;

            // 2. Append Ladybird's post-quantum public key to `~/.ssh/authorized_keys`.
            let (exit_code, output) =
                tokio::time::timeout(hop.connect_timeout, run_remote_command(&session, &install_cmd))
                    .await
                    .map_err(|_| "Timed out installing Ladybird public key on remote host".to_owned())??;

            let _ = session.disconnect(Disconnect::ByApplication, "", "en").await;
            for jump in jump_handles {
                let _ = jump.disconnect(Disconnect::ByApplication, "", "en").await;
            }

            if exit_code != 0 {
                return Err(format!(
                    "Remote host returned exit status {exit_code} while updating ~/.ssh/authorized_keys{}",
                    if output.is_empty() {
                        String::new()
                    } else {
                        format!(": {output}")
                    }
                ));
            }

            // 3. Immediately verify key-based login with Ladybird's PQ key (never retaining the password).
            let (mut verify_session, verify_jumps, _) = connect_raw_session(&hop, None, &ssh_config, 0)
                .await
                .map_err(|_| "Key was installed, but reconnecting to verify key authentication failed".to_owned())?;
            let verified_alg = tokio::time::timeout(
                hop.connect_timeout,
                authenticate_session(&mut verify_session, &hop, AuthMode::LadybirdKey),
            )
            .await
            .map_err(|_| "Timed out verifying Ladybird key login after enrollment".to_owned())??;

            let _ = verify_session.disconnect(Disconnect::ByApplication, "", "en").await;
            for jump in verify_jumps {
                let _ = jump.disconnect(Disconnect::ByApplication, "", "en").await;
            }

            Ok(json!({
                "ok": true,
                "algorithm": keys.pq_key.public_key().algorithm().as_str(),
                "verifiedAlgorithm": verified_alg,
                "publicKey": pq_pub_line,
                "fingerprint": pq_fp,
                "host": hop.hostname,
                "port": hop.port,
                "user": hop.user,
                "hostKeyType": observed.as_ref().map(|k| k.algorithm.as_str()).unwrap_or(""),
                "hostKeyFingerprint": observed.as_ref().map(|k| k.fingerprint.as_str()).unwrap_or(""),
            }))
        })
    }
}

/// Handles WebExtension `browser.proxy.ssh.*` calls (gated by `"proxy"` permission in `api.rs`).
pub fn handle_extension_api(function: &str, arguments: &[Value]) -> Result<Value, String> {
    match function {
        "getPublicKey" => ladybird_public_key_info(),
        "listConfigHosts" => Ok(list_ssh_config_hosts()),
        "probeHost" => {
            let details = arguments
                .first()
                .and_then(Value::as_object)
                .ok_or_else(|| "proxy.ssh.probeHost expects a details object".to_owned())?;
            let host = details
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "proxy.ssh.probeHost requires a non-empty host".to_owned())?;
            let port = parse_optional_json_port(details)?;
            let user = details
                .get("user")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let auth_mode = details
                .get("auth")
                .and_then(Value::as_str)
                .map(AuthMode::parse)
                .transpose()?
                .unwrap_or(AuthMode::Auto);
            let trust_host_key = details.get("trustHostKey").and_then(Value::as_bool).unwrap_or(false);
            SshTunnelManager::global().probe_host(host, port, user, auth_mode, trust_host_key)
        }
        "connectPassword" => {
            let details = arguments
                .first()
                .and_then(Value::as_object)
                .ok_or_else(|| "proxy.ssh.connectPassword expects a details object".to_owned())?;
            let host = details
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "proxy.ssh.connectPassword requires a non-empty host".to_owned())?;
            let port = parse_optional_json_port(details)?;
            let user = details
                .get("user")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let password = details
                .get("password")
                .and_then(Value::as_str)
                .ok_or_else(|| "proxy.ssh.connectPassword requires a password string".to_owned())?;
            let trust_host_key = details.get("trustHostKey").and_then(Value::as_bool).unwrap_or(false);
            SshTunnelManager::global().connect_with_password(host, port, user, password, trust_host_key)
        }
        "enrollKey" => {
            let details = arguments
                .first()
                .and_then(Value::as_object)
                .ok_or_else(|| "proxy.ssh.enrollKey expects a details object".to_owned())?;
            let host = details
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "proxy.ssh.enrollKey requires a non-empty host".to_owned())?;
            let port = parse_optional_json_port(details)?;
            let user = details
                .get("user")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let password = details
                .get("password")
                .and_then(Value::as_str)
                .ok_or_else(|| "proxy.ssh.enrollKey requires a password string".to_owned())?;
            let trust_host_key = details.get("trustHostKey").and_then(Value::as_bool).unwrap_or(false);
            let include_fallback_key = details
                .get("includeFallbackKey")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            SshTunnelManager::global().enroll_ladybird_key(
                host,
                port,
                user,
                password,
                trust_host_key,
                include_fallback_key,
            )
        }
        other => Err(format!("proxy.ssh.{other}() is not supported")),
    }
}

fn parse_optional_json_port(details: &serde_json::Map<String, Value>) -> Result<Option<u16>, String> {
    let Some(raw) = details.get("port") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let Some(num) = raw.as_u64() else {
        return Err("port must be an integer between 1 and 65535".to_owned());
    };
    let port = u16::try_from(num)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "port must be between 1 and 65535".to_owned())?;
    Ok(Some(port))
}

/// Public entry point: returns true if `url` uses `socks5h+ssh://` or `socks5+ssh://`.
pub fn is_ssh_proxy_url(url: &str) -> bool {
    SshProxySpec::has_ssh_proxy_scheme(url)
}

/// Public entry point: ensures an in-process SSH SOCKS5 tunnel is active for `url` and returns
/// `socks5h://127.0.0.1:<port>` (or `socks5://127.0.0.1:<port>`).
pub fn resolve_ssh_proxy_url(url: &str) -> Result<String, String> {
    SshTunnelManager::global().resolve_url(url)
}

/// Opens the tunnels that a proxy.settings value names, so that a value whose host cannot be reached is refused before
/// it takes the place of a working one.
pub fn open_tunnels_of_settings(value: &Value) -> Result<(), String> {
    for key in ["socks", "http", "ssl"] {
        if let Some(url) = value.get(key).and_then(Value::as_str)
            && SshProxySpec::has_ssh_proxy_scheme(url)
        {
            resolve_ssh_proxy_url(url)?;
        }
    }
    Ok(())
}

/// Tears down any active SSH tunnels not referenced in `active_urls`.
pub fn retain_only_ssh_tunnels(active_urls: &[&str]) {
    SshTunnelManager::global().retain_only(active_urls);
}

/// Stops all active SSH tunnels (called on browser shutdown).
pub fn stop_all_ssh_tunnels() {
    SshTunnelManager::global().stop_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::server::{
        self, Auth, ChannelOpenHandle, Msg as ServerMsg, Server as _, Session as ServerSession, VerifiedPublicKey,
    };
    use russh::{Channel, ChannelId};

    #[test]
    fn parses_socks5h_and_socks5_ssh_urls_and_auth_modes() {
        let spec = SshProxySpec::parse("socks5h+ssh://my-box").unwrap();
        assert!(spec.resolve_hostnames);
        assert_eq!(spec.user, None);
        assert_eq!(spec.host, "my-box");
        assert_eq!(spec.port, None);
        assert_eq!(spec.auth_mode, AuthMode::Auto);
        assert_eq!(spec.resolved_loopback_url(12345), "socks5h://127.0.0.1:12345");

        let spec = SshProxySpec::parse("SOCKS5+SSH://alice@bastion.internal:2222?auth=agent").unwrap();
        assert!(!spec.resolve_hostnames);
        assert_eq!(spec.user.as_deref(), Some("alice"));
        assert_eq!(spec.host, "bastion.internal");
        assert_eq!(spec.port, Some(2222));
        assert_eq!(spec.auth_mode, AuthMode::Agent);

        let spec = SshProxySpec::parse("socks5h+ssh://root@10.0.0.5?auth=ladybird").unwrap();
        assert_eq!(spec.auth_mode, AuthMode::LadybirdKey);

        assert!(SshProxySpec::parse("socks5h+ssh://-oProxyCommand=evil").is_err());
        assert!(SshProxySpec::parse("socks5h+ssh://bad host").is_err());
        assert!(SshProxySpec::parse("socks5h+ssh://host?auth=invalid").is_err());
        assert!(SshProxySpec::parse("socks5h://127.0.0.1:1080").is_err());
    }

    #[test]
    fn generates_and_reloads_post_quantum_mldsa44_ed25519_keypair() {
        let tmp = std::env::temp_dir().join(format!("ladybird-pq-key-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let first = ensure_ladybird_keys_in(&tmp).unwrap();
        assert_eq!(first.pq_key.public_key().algorithm().as_str(), "ssh-mldsa44-ed25519");
        assert_eq!(first.fallback_key.public_key().algorithm().as_str(), "ssh-ed25519");

        // Reloading from disk returns the identical key material.
        let second = ensure_ladybird_keys_in(&tmp).unwrap();
        assert_eq!(
            first.pq_key.public_key().key_data(),
            second.pq_key.public_key().key_data()
        );
        assert_eq!(
            first.fallback_key.public_key().key_data(),
            second.fallback_key.public_key().key_data()
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolves_host_alias_from_ssh_config() {
        let mut raw = b"Host my-box\n  HostName 10.20.30.40\n  User deploy\n  Port 2200\n  IdentityFile ~/.ssh/custom_ed25519\n  ProxyJump bastion\n  StrictHostKeyChecking accept-new\n"
            .as_slice();
        let cfg = SshConfig::default()
            .parse(&mut raw, ParseRule::ALLOW_UNKNOWN_FIELDS)
            .unwrap();

        let hop = resolve_hop(&cfg, "my-box", None, None);
        assert_eq!(hop.hostname, "10.20.30.40");
        assert_eq!(hop.user, "deploy");
        assert_eq!(hop.port, 2200);
        assert_eq!(hop.proxy_jump, vec!["bastion".to_owned()]);
        assert_eq!(hop.strict_host_key_checking, StrictHostKeyChecking::AcceptNew);
        assert!(hop.identity_files.iter().any(|p| p.ends_with(".ssh/custom_ed25519")));

        let overridden = resolve_hop(&cfg, "my-box", Some("root"), Some(2222));
        assert_eq!(overridden.user, "root");
        assert_eq!(overridden.port, 2222);
    }

    #[test]
    fn a_list_of_jumps_keeps_its_order() {
        let mut raw = b"Host inner\n  ProxyJump first,you@second:2222\n".as_slice();
        let cfg = SshConfig::default()
            .parse(&mut raw, ParseRule::ALLOW_UNKNOWN_FIELDS)
            .unwrap();
        assert_eq!(
            resolve_hop(&cfg, "inner", None, None).proxy_jump,
            ["first", "you@second:2222"]
        );
    }

    #[derive(Clone)]
    struct TestSshServer {
        expected_client_key: russh::keys::PublicKey,
    }

    impl server::Server for TestSshServer {
        type Handler = TestSshServerHandler;

        fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
            TestSshServerHandler {
                expected_client_key: self.expected_client_key.clone(),
            }
        }
    }

    struct TestSshServerHandler {
        expected_client_key: russh::keys::PublicKey,
    }

    impl server::Handler for TestSshServerHandler {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            public_key: VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            if public_key.public_key.key_data() == self.expected_client_key.key_data() {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<ServerMsg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: ChannelOpenHandle,
            _session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let Ok(mut upstream) = TcpStream::connect((host_to_connect, port_to_connect as u16)).await else {
                let _ = reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            };
            reply.accept().await;
            tokio::spawn(async move {
                let mut ssh_stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut upstream).await;
            });
            Ok(())
        }

        async fn channel_close(
            &mut self,
            _channel: ChannelId,
            _session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn end_to_end_in_process_socks5_over_post_quantum_mldsa44_ed25519_ssh() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let echo_port = echo_listener.local_addr().unwrap().port();
            let echo_task = tokio::spawn(async move {
                if let Ok((mut socket, _)) = echo_listener.accept().await {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = socket.read(&mut buf).await {
                        let _ = socket.write_all(&buf[..n]).await;
                    }
                }
            });

            // Use a real hybrid post-quantum ML-DSA-44 + Ed25519 client key!
            let host_key = PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&[1u8; 32])), "").unwrap();
            let client_pq_key = PrivateKey::new(
                KeypairData::MlDsa44Ed25519(MlDsa44Ed25519Keypair::from_seed(&[9u8; 64]).unwrap()),
                "ladybird-pq",
            )
            .unwrap();
            let mut server_config = server::Config::default();
            server_config.keys.push(host_key);
            let server_config = Arc::new(server_config);

            let ssh_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let ssh_port = ssh_listener.local_addr().unwrap().port();
            let mut test_server = TestSshServer {
                expected_client_key: client_pq_key.public_key().clone(),
            };
            let server_task = tokio::spawn(async move {
                let _ = test_server.run_on_socket(server_config, &ssh_listener).await;
            });

            let handler = SshClientHandler {
                alias: "127.0.0.1".to_owned(),
                hostname: "127.0.0.1".to_owned(),
                port: ssh_port,
                strict_host_key_checking: StrictHostKeyChecking::No,
                host_key_error: Arc::new(Mutex::new(None)),
                observed_host_key: Arc::new(Mutex::new(None)),
            };
            let mut session = client::connect(Arc::new(SshClientConfig::default()), ("127.0.0.1", ssh_port), handler)
                .await
                .unwrap();
            let auth = session
                .authenticate_publickey("testuser", PrivateKeyWithHashAlg::new(Arc::new(client_pq_key), None))
                .await
                .unwrap();
            assert!(auth.success());

            let tunnel = spawn_socks5_listener(Arc::new(session), Vec::new()).await.unwrap();
            let socks_port = tunnel.local_port;

            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await.unwrap();
            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut greeting_reply = [0u8; 2];
            client.read_exact(&mut greeting_reply).await.unwrap();
            assert_eq!(greeting_reply, [0x05, 0x00]);

            let host = b"127.0.0.1";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&echo_port.to_be_bytes());
            client.write_all(&req).await.unwrap();

            let mut connect_reply = [0u8; 10];
            client.read_exact(&mut connect_reply).await.unwrap();
            assert_eq!(connect_reply[0], 0x05);
            assert_eq!(connect_reply[1], 0x00);

            client.write_all(b"hello-pq-mldsa44-socks5").await.unwrap();
            let mut echoed = [0u8; 23];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"hello-pq-mldsa44-socks5");

            tunnel.shutdown();
            server_task.abort();
            echo_task.abort();
        });
    }
}
