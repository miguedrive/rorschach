use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

pub mod nids;
pub use nids::{
    clear_nids_alerts_history, evaluate_connections_nids, load_local_threat_indicators,
    load_nids_alerts_history, NidsAlert, NidsEvaluation,
};

pub mod updater;
pub use updater::{
    cached_indicators_count, check_github_release, sync_free_threat_feed,
    sync_free_threat_feed_with_progress,
};

#[derive(Debug, Clone)]
pub struct NetworkDevice {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub device_type: String,
    pub is_gateway: bool,
    pub blocked: bool,
}

#[derive(Debug, Clone)]
pub struct FileScanReport {
    pub file_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub status: String,
    pub is_threat: bool,
}

#[derive(Debug, Clone)]
pub struct ActiveConnection {
    pub local_addr: String,
    pub remote_ip: String,
    pub remote_port: String,
    pub resolved_host: String,
    pub state: String,
    pub blocked: bool,
}

#[derive(Debug, Clone)]
pub struct FolderScanSummary {
    pub files_scanned: usize,
    pub threats_found: Vec<String>,
    pub skipped_files: usize,
}

#[derive(Deserialize)]
struct MalwareBazaarResponse {
    query_status: String,
    data: Option<Vec<MalwareBazaarEntry>>,
}

#[derive(Deserialize)]
struct MalwareBazaarEntry {
    signature: Option<String>,
    file_type: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct KnownDevicesStore {
    known_macs: Vec<String>,
}

fn local_computer_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Equipo-Local".to_string())
}

fn find_active_interface() -> Option<default_net::Interface> {
    let interfaces = default_net::get_interfaces();
    if let Ok(gw) = default_net::get_default_gateway() {
        if let Some(iface) = interfaces.iter().find(|i| {
            !i.is_loopback()
                && i.ipv4.iter().any(|ip| {
                    let oct_if = ip.addr.octets();
                    let oct_gw = match gw.ip_addr {
                        IpAddr::V4(v4) => v4.octets(),
                        IpAddr::V6(_) => return false,
                    };
                    oct_if[0] == oct_gw[0] && oct_if[1] == oct_gw[1] && oct_if[2] == oct_gw[2]
                })
        }) {
            return Some(iface.clone());
        }
    }

    interfaces
        .into_iter()
        .find(|i| !i.ipv4.is_empty() && !i.is_loopback())
}

fn resolve_device_hostname(ip_str: &str, is_gateway: bool, is_self: bool) -> String {
    if is_self {
        return local_computer_name();
    }

    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return "Desconocido".to_string();
    };

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let resolved = dns_lookup::lookup_addr(&ip).ok();
        let _ = tx.send(resolved);
    });

    if let Ok(Some(name)) = rx.recv_timeout(Duration::from_millis(250)) {
        let trimmed = name.trim().to_string();
        if !trimmed.is_empty() && trimmed != ip_str {
            return trimmed;
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = Command::new("nbtstat").args(["-A", ip_str]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if line.contains("<00>") || line.contains("<20>") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if let Some(first) = parts.first() {
                        let candidate = first.trim();
                        if !candidate.is_empty()
                            && !candidate.starts_with("WORKGROUP")
                            && !candidate.starts_with("MSHOME")
                        {
                            return candidate.to_string();
                        }
                    }
                }
            }
        }
    }

    if is_gateway {
        "gateway.local".to_string()
    } else {
        "Sin nombre de red".to_string()
    }
}

fn guess_device_label(
    ip: &str,
    mac: &str,
    hostname: &str,
    is_gateway: bool,
    is_self: bool,
) -> String {
    if is_self {
        return "Este Equipo (Local)".to_string();
    }
    if is_gateway {
        return "Router Principal (Gateway)".to_string();
    }

    let h_lower = hostname.to_lowercase();
    if h_lower.contains("desktop-") || h_lower.contains("pc-") || h_lower.contains("laptop") {
        return "PC / Notebook".to_string();
    }
    if h_lower.contains("android") || h_lower.contains("iphone") || h_lower.contains("galaxy") {
        return "Teléfono / Tablet".to_string();
    }

    let prefix = mac.to_uppercase();
    if prefix.starts_with("DC:A6:32") || prefix.starts_with("B8:27:EB") {
        "Raspberry Pi / Servidor Linux".to_string()
    } else if prefix.starts_with("00:1A:2B") || prefix.starts_with("F8:FF:C2") {
        "Dispositivo Móvil / Tablet".to_string()
    } else if ip.ends_with(".1") || ip.ends_with(".254") {
        "Nodo de Red".to_string()
    } else {
        "Equipo Conectado en LAN".to_string()
    }
}

fn is_valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac
            .split(':')
            .all(|byte_str| byte_str.len() == 2 && u8::from_str_radix(byte_str, 16).is_ok())
}

fn ping_sweep_local_subnet(subnet_prefix: [u8; 3]) {
    #[cfg(target_os = "windows")]
    {
        std::thread::spawn(move || {
            let mut handles = Vec::new();
            for host in 1u8..=254u8 {
                let ip = format!(
                    "{}.{}.{}.{}",
                    subnet_prefix[0], subnet_prefix[1], subnet_prefix[2], host
                );
                handles.push(std::thread::spawn(move || {
                    let _ = Command::new("ping")
                        .args(["-n", "1", "-w", "150", &ip])
                        .output();
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
    }

    #[cfg(target_os = "linux")]
    {
        std::thread::spawn(move || {
            for host in 1u8..=254u8 {
                let ip = format!(
                    "{}.{}.{}.{}",
                    subnet_prefix[0], subnet_prefix[1], subnet_prefix[2], host
                );
                let _ = Command::new("ping")
                    .args(["-c", "1", "-W", "1", &ip])
                    .output();
            }
        });
    }
}

pub fn scan_local_network() -> Result<Vec<NetworkDevice>> {
    let active_iface = find_active_interface();
    let mut self_ip_str = String::new();
    let mut self_mac_str = String::new();

    if let Some(ref iface) = active_iface {
        if let Some(ipv4) = iface.ipv4.first() {
            self_ip_str = ipv4.addr.to_string();
            let octets = ipv4.addr.octets();
            ping_sweep_local_subnet([octets[0], octets[1], octets[2]]);
        }
        if let Some(mac) = iface.mac_addr {
            self_mac_str = mac.to_string().to_uppercase();
        }
    }

    std::thread::sleep(std::time::Duration::from_millis(450));

    let gateway_ip = default_net::get_default_gateway()
        .map(|g| g.ip_addr.to_string())
        .unwrap_or_default();

    let mut devices = Vec::new();
    let mut seen_ips = HashSet::new();

    if !self_ip_str.is_empty() && seen_ips.insert(self_ip_str.clone()) {
        let mac_clean = if is_valid_mac(&self_mac_str) {
            self_mac_str
        } else {
            "LOCAL-HOST".to_string()
        };
        let is_gw = self_ip_str == gateway_ip;
        let hostname = resolve_device_hostname(&self_ip_str, is_gw, true);
        devices.push(NetworkDevice {
            device_type: guess_device_label(&self_ip_str, &mac_clean, &hostname, is_gw, true),
            ip: self_ip_str,
            mac: mac_clean,
            hostname,
            is_gateway: is_gw,
            blocked: false,
        });
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ip").args(["neigh", "show"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 && parts.contains(&"lladdr") {
                    let ip = parts[0].to_string();
                    if ip.parse::<Ipv4Addr>().is_err() || !seen_ips.insert(ip.clone()) {
                        continue;
                    }
                    if let Some(pos) = parts.iter().position(|&x| x == "lladdr") {
                        if let Some(mac_raw) = parts.get(pos + 1) {
                            let mac = mac_raw.to_uppercase();
                            if is_valid_mac(&mac) && !mac.starts_with("FF:FF:FF") {
                                let is_gw = ip == gateway_ip;
                                let hostname = resolve_device_hostname(&ip, is_gw, false);
                                devices.push(NetworkDevice {
                                    device_type: guess_device_label(
                                        &ip, &mac, &hostname, is_gw, false,
                                    ),
                                    ip,
                                    mac,
                                    hostname,
                                    is_gateway: is_gw,
                                    blocked: false,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = Command::new("arp").args(["-a"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let ip = parts[0].to_string();
                    if ip.parse::<Ipv4Addr>().is_err() || !seen_ips.insert(ip.clone()) {
                        continue;
                    }

                    let mac = parts[1].replace('-', ":").to_uppercase();
                    if is_valid_mac(&mac)
                        && !mac.starts_with("01:00:5E")
                        && !mac.starts_with("FF:FF:FF")
                    {
                        let is_gw = ip == gateway_ip;
                        let hostname = resolve_device_hostname(&ip, is_gw, false);
                        devices.push(NetworkDevice {
                            device_type: guess_device_label(&ip, &mac, &hostname, is_gw, false),
                            ip,
                            mac,
                            hostname,
                            is_gateway: is_gw,
                            blocked: false,
                        });
                    }
                }
            }
        }
    }

    Ok(devices)
}

pub fn toggle_device_block(ip_str: &str, currently_blocked: bool) -> Result<bool> {
    let ip: IpAddr = ip_str.parse()?;
    if currently_blocked {
        rorschach_os::unblock_ip(ip)?;
        Ok(false)
    } else {
        rorschach_os::block_ip(ip)?;
        Ok(true)
    }
}

fn known_devices_file_path() -> std::path::PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_known_macs.json");
    base
}

pub fn sync_known_devices(devices: &[NetworkDevice]) -> Result<Vec<String>> {
    let path = known_devices_file_path();
    let mut store = if path.exists() {
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        serde_json::from_str::<KnownDevicesStore>(&content).unwrap_or_default()
    } else {
        let initial_macs: Vec<String> = devices
            .iter()
            .filter(|d| is_valid_mac(&d.mac))
            .map(|d| d.mac.to_uppercase())
            .collect();
        let initial_store = KnownDevicesStore {
            known_macs: initial_macs,
        };
        if let Ok(json) = serde_json::to_string_pretty(&initial_store) {
            let _ = std::fs::write(&path, json);
        }
        return Ok(Vec::new());
    };

    let mut known_set: HashSet<String> = store.known_macs.iter().map(|m| m.to_uppercase()).collect();
    let mut newly_seen = Vec::new();

    for dev in devices {
        let mac_upper = dev.mac.to_uppercase();
        if is_valid_mac(&mac_upper) && !known_set.contains(&mac_upper) {
            known_set.insert(mac_upper.clone());
            store.known_macs.push(mac_upper);
            newly_seen.push(format!("{} ({})", dev.ip, dev.mac));
        }
    }

    if !newly_seen.is_empty() {
        if let Ok(json) = serde_json::to_string_pretty(&store) {
            let _ = std::fs::write(&path, json);
        }
    }

    Ok(newly_seen)
}

pub fn compute_file_sha256(path: &Path) -> Result<(String, u64)> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(anyhow!("La ruta seleccionada no es un archivo regular."));
    }

    let size_bytes = metadata.len();
    let max_bytes = 150 * 1024 * 1024;
    if size_bytes > max_bytes {
        return Err(anyhow!(
            "Archivo demasiado grande ({} MB). Límite actual: 150 MB.",
            size_bytes / (1024 * 1024)
        ));
    }

    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];

    loop {
        let read_count = file.read(&mut buffer)?;
        if read_count == 0 {
            break;
        }
        hasher.update(&buffer[..read_count]);
    }

    let hash_hex = format!("{:x}", hasher.finalize());
    Ok((hash_hex, size_bytes))
}

pub async fn check_hash_threat_intel(path_str: &str) -> Result<FileScanReport> {
    let clean_path = path_str.trim().trim_matches('"');
    let path = Path::new(clean_path);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archivo")
        .to_string();

    let (sha256, size_bytes) = compute_file_sha256(path)?;

    let local_indicators = load_local_threat_indicators();
    if local_indicators
        .iter()
        .any(|ind| ind == &sha256.to_lowercase())
    {
        return Ok(FileScanReport {
            file_name,
            sha256,
            size_bytes,
            status: "AMENAZA DETECTADA en caché local de inteligencia de amenazas".to_string(),
            is_threat: true,
        });
    }

    let client = reqwest::Client::builder()
        .user_agent("Rorschach-Shield/0.1")
        .timeout(std::time::Duration::from_secs(10))
        .build()?;

    let params = [("query", "get_info"), ("hash", sha256.as_str())];
    let resp = client
        .post("https://mb-api.abuse.ch/api/v1/")
        .form(&params)
        .send()
        .await?;

    let parsed: MalwareBazaarResponse = resp.json().await?;

    if parsed.query_status == "ok" {
        let detail = parsed
            .data
            .and_then(|mut v| v.pop())
            .map(|entry| {
                let sig = entry
                    .signature
                    .unwrap_or_else(|| "Amenaza conocida".to_string());
                let ftype = entry.file_type.unwrap_or_else(|| "binario".to_string());
                format!("AMENAZA DETECTADA: {} ({})", sig, ftype)
            })
            .unwrap_or_else(|| "AMENAZA DETECTADA en MalwareBazaar".to_string());

        Ok(FileScanReport {
            file_name,
            sha256,
            size_bytes,
            status: detail,
            is_threat: true,
        })
    } else {
        Ok(FileScanReport {
            file_name,
            sha256,
            size_bytes,
            status: "Sin coincidencias en caché local ni MalwareBazaar (Hash limpio / desconocido)"
                .to_string(),
            is_threat: false,
        })
    }
}

fn is_private_or_loopback_ip(ip_str: &str) -> bool {
    if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
        ip.is_loopback() || ip.is_private() || ip.is_unspecified()
    } else {
        true
    }
}

fn resolve_remote_host_fast(ip_str: &str) -> String {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return "IP inválida".to_string();
    };

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let resolved = dns_lookup::lookup_addr(&ip).ok();
        let _ = tx.send(resolved);
    });

    if let Ok(Some(name)) = rx.recv_timeout(Duration::from_millis(80)) {
        let trimmed = name.trim().to_string();
        if !trimmed.is_empty() && trimmed != ip_str {
            return trimmed;
        }
    }

    "Sin registro PTR inverso".to_string()
}

pub fn list_active_connections() -> Vec<ActiveConnection> {
    let mut raw_entries: Vec<(String, String, String, String)> = Vec::new();
    let mut seen = HashSet::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = Command::new("netstat").args(["-ano", "-p", "TCP"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 && parts[0].eq_ignore_ascii_case("TCP") {
                    let local = parts[1];
                    let remote = parts[2];
                    let state = parts[3];

                    if let Some((rip, rport)) = remote.rsplit_once(':') {
                        let clean_ip = rip.trim_matches(|c| c == '[' || c == ']');
                        if clean_ip.parse::<Ipv4Addr>().is_ok()
                            && !is_private_or_loopback_ip(clean_ip)
                        {
                            let key = format!("{}:{}", clean_ip, rport);
                            if seen.insert(key) {
                                raw_entries.push((
                                    local.to_string(),
                                    clean_ip.to_string(),
                                    rport.to_string(),
                                    state.to_string(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ss").args(["-tn"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let state = parts[0];
                    let local = parts[2];
                    let remote = parts[3];
                    if let Some((rip, rport)) = remote.rsplit_once(':') {
                        let clean_ip = rip.trim_matches(|c| c == '[' || c == ']');
                        if clean_ip.parse::<Ipv4Addr>().is_ok()
                            && !is_private_or_loopback_ip(clean_ip)
                        {
                            let key = format!("{}:{}", clean_ip, rport);
                            if seen.insert(key) {
                                raw_entries.push((
                                    local.to_string(),
                                    clean_ip.to_string(),
                                    rport.to_string(),
                                    state.to_string(),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    let unique_ips: Vec<String> = {
        let mut ips_set = HashSet::new();
        for (_, rip, _, _) in &raw_entries {
            ips_set.insert(rip.clone());
        }
        ips_set.into_iter().collect()
    };

    let (tx, rx) = mpsc::channel();
    for ip in unique_ips {
        let tx_clone = tx.clone();
        std::thread::spawn(move || {
            let host = resolve_remote_host_fast(&ip);
            let _ = tx_clone.send((ip, host));
        });
    }
    drop(tx);

    let mut host_map = std::collections::HashMap::new();
    for (ip, host) in rx {
        host_map.insert(ip, host);
    }

    raw_entries
        .into_iter()
        .map(|(local_addr, remote_ip, remote_port, state)| {
            let resolved_host = host_map
                .remove(&remote_ip)
                .unwrap_or_else(|| "Sin registro PTR inverso".to_string());
            ActiveConnection {
                local_addr,
                remote_ip,
                remote_port,
                resolved_host,
                state,
                blocked: false,
            }
        })
        .collect()
}

/// Escanea una carpeta localmente calculando SHA256 y comparando contra la caché de amenazas
pub fn scan_directory_local(dir_str: &str) -> Result<FolderScanSummary> {
    let clean_path = dir_str.trim().trim_matches('"');
    let root = Path::new(clean_path);
    if !root.exists() || !root.is_dir() {
        return Err(anyhow!("La ruta indicada no es una carpeta válida."));
    }

    let indicators: HashSet<String> = load_local_threat_indicators().into_iter().collect();
    let mut stack = vec![root.to_path_buf()];
    let mut files_scanned = 0usize;
    let mut skipped_files = 0usize;
    let mut threats_found = Vec::new();
    let max_files_limit = 500usize;

    while let Some(current_dir) = stack.pop() {
        if files_scanned >= max_files_limit {
            break;
        }

        let Ok(entries) = std::fs::read_dir(&current_dir) else {
            skipped_files += 1;
            continue;
        };

        for entry in entries.flatten() {
            if files_scanned >= max_files_limit {
                break;
            }
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                match compute_file_sha256(&path) {
                    Ok((sha256, _)) => {
                        files_scanned += 1;
                        if indicators.contains(&sha256.to_lowercase()) {
                            threats_found.push(format!(
                                "{} (SHA256: {}...)",
                                path.display(),
                                &sha256[..12]
                            ));
                        }
                    }
                    Err(_) => {
                        skipped_files += 1;
                    }
                }
            }
        }
    }

    Ok(FolderScanSummary {
        files_scanned,
        threats_found,
        skipped_files,
    })
}