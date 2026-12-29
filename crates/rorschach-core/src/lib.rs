use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

pub mod nids;
pub use nids::{
    allowlist_file_path, append_nids_alerts_history, clear_nids_alerts_history,
    evaluate_network_nids, is_connection_allowlisted, load_allowlist_entries,
    load_local_threat_indicators, load_nids_alerts_history, NidsAlert, NidsEvaluation,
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
pub struct ActiveConnection {
    pub local_addr: String,
    pub remote_ip: String,
    pub remote_port: String,
    pub resolved_host: String,
    pub state: String,
    pub blocked: bool,
}

#[derive(Serialize, Deserialize, Default)]
struct KnownDevicesStore {
    known_macs: Vec<String>,
}

#[cfg(target_os = "windows")]
fn hidden_command(program: &str) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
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

    if let Ok(Some(name)) = rx.recv_timeout(Duration::from_millis(120)) {
        let trimmed = name.trim().to_string();
        if !trimmed.is_empty() && trimmed != ip_str {
            return trimmed;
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

fn ping_sweep_local_subnet_async(subnet_prefix: [u8; 3]) {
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
                    let _ = hidden_command("ping")
                        .args(["-n", "1", "-w", "80", &ip])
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
            let mut handles = Vec::new();
            for host in 1u8..=254u8 {
                let ip = format!(
                    "{}.{}.{}.{}",
                    subnet_prefix[0], subnet_prefix[1], subnet_prefix[2], host
                );
                handles.push(std::thread::spawn(move || {
                    let _ = Command::new("ping")
                        .args(["-c", "1", "-W", "1", &ip])
                        .output();
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
    }
}

fn read_arp_table_entries(gateway_ip: &str) -> Vec<(String, String, bool)> {
    let mut entries = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ip").args(["neigh", "show"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 && parts.contains(&"lladdr") {
                    let ip = parts[0].to_string();
                    if ip.parse::<Ipv4Addr>().is_err() {
                        continue;
                    }
                    if let Some(pos) = parts.iter().position(|&x| x == "lladdr") {
                        if let Some(mac_raw) = parts.get(pos + 1) {
                            let mac = mac_raw.to_uppercase();
                            if is_valid_mac(&mac) && !mac.starts_with("FF:FF:FF") {
                                entries.push((ip.clone(), mac, ip == gateway_ip));
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = hidden_command("arp").args(["-a"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let ip = parts[0].to_string();
                    if ip.parse::<Ipv4Addr>().is_err() {
                        continue;
                    }
                    let mac = parts[1].replace('-', ":").to_uppercase();
                    if is_valid_mac(&mac)
                        && !mac.starts_with("01:00:5E")
                        && !mac.starts_with("FF:FF:FF")
                    {
                        entries.push((ip.clone(), mac, ip == gateway_ip));
                    }
                }
            }
        }
    }

    entries
}

/// Escaneo progresivo: emite dispositivos en tiempo real vía `on_device` y avisa progreso `on_progress(done, total, status)`.
pub fn scan_local_network_streaming<FDevice, FProgress>(
    mut on_device: FDevice,
    mut on_progress: FProgress,
) -> Result<Vec<NetworkDevice>>
where
    FDevice: FnMut(NetworkDevice),
    FProgress: FnMut(usize, usize, String),
{
    let active_iface = find_active_interface();
    let mut self_ip_str = String::new();
    let mut self_mac_str = String::new();

    if let Some(ref iface) = active_iface {
        if let Some(ipv4) = iface.ipv4.first() {
            self_ip_str = ipv4.addr.to_string();
            let octets = ipv4.addr.octets();
            ping_sweep_local_subnet_async([octets[0], octets[1], octets[2]]);
        }
        if let Some(mac) = iface.mac_addr {
            self_mac_str = mac.to_string().to_uppercase();
        }
    }

    on_progress(0, 1, "Descubriendo interfaz y gateway...".to_string());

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
        let dev = NetworkDevice {
            device_type: guess_device_label(&self_ip_str, &mac_clean, &hostname, is_gw, true),
            ip: self_ip_str,
            mac: mac_clean,
            hostname,
            is_gateway: is_gw,
            blocked: false,
        };
        on_device(dev.clone());
        devices.push(dev);
    }

    let rounds = [180u64, 350u64, 550u64];
    for (round_idx, wait_ms) in rounds.iter().enumerate() {
        on_progress(
            round_idx,
            rounds.len(),
            format!("Sondeando subred LAN (pasada {}/{})...", round_idx + 1, rounds.len()),
        );
        std::thread::sleep(Duration::from_millis(*wait_ms));

        let arp_entries = read_arp_table_entries(&gateway_ip);
        let total_entries = arp_entries.len();
        for (i, (ip, mac, is_gw)) in arp_entries.into_iter().enumerate() {
            if !seen_ips.insert(ip.clone()) {
                continue;
            }
            let hostname = resolve_device_hostname(&ip, is_gw, false);
            let dev = NetworkDevice {
                device_type: guess_device_label(&ip, &mac, &hostname, is_gw, false),
                ip,
                mac,
                hostname,
                is_gateway: is_gw,
                blocked: false,
            };
            on_device(dev.clone());
            devices.push(dev);
            on_progress(
                i + 1,
                total_entries.max(1),
                format!("Detectados {} equipos en LAN...", devices.len()),
            );
        }
    }

    on_progress(1, 1, format!("Escaneo LAN finalizado ({} equipos).", devices.len()));
    Ok(devices)
}

pub fn scan_local_network() -> Result<Vec<NetworkDevice>> {
    scan_local_network_streaming(|_| {}, |_, _, _| {})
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
        if let Ok(output) = hidden_command("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
        {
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