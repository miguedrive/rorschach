use crate::ActiveConnection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NidsAlert {
    pub timestamp: String,
    pub category: String,     // "BOT / ATAQUE", "MINERÍA RED", "MINERÍA PROCESO", "COMPORTAMIENTO"
    pub remote_ip: String,
    pub remote_port: String,
    pub resolved_host: String,
    pub severity: String,     // "ALTA" o "MEDIA"
    pub reason: String,
    pub blockable_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NidsEvaluation {
    pub alerts: Vec<NidsAlert>,
    pub matched_ips: HashSet<String>,
}

const MINER_PORT_HINTS: &[(u16, &str)] = &[
    (3002, "Puerto de pool de minería / ZEC (3002)"),
    (3004, "Puerto de pool de minería / DASH (3004)"),
    (3015, "Puerto de pool de minería / KAS (3015)"),
    (3333, "Puerto Stratum típico de minería (3333)"),
    (4444, "Puerto Stratum / shell remoto frecuente en mineros y bots (4444)"),
    (5555, "Puerto Stratum / pool de minería (5555)"),
    (7777, "Puerto de pool / nodo de minería (7777)"),
    (8333, "Puerto de red / pool cripto (8333)"),
    (14444, "Puerto Stratum TLS/SSL común en mineros (14444)"),
    (17070, "Puerto Stratum TLS alternativo (17070)"),
    (45560, "Puerto habitual de pools Monero/RandomX (45560)"),
    (50001, "Puerto Stratum / TCP clásico (50001)"),
    (50002, "Puerto Stratum / TLS clásico (50002)"),
];

const POOL_HOST_KEYWORDS: &[&str] = &[
    "stratum",
    "miningpool",
    "mineria",
    "nanopool",
    "f2pool",
    "2miners",
    "nicehash",
    "supportxmr",
    "c3pool",
    "moneroocean",
    "herominers",
    "kryptex",
    "unmineable",
    "ethermine",
    "flypool",
    "poolin",
    "antpool",
    "viabtc",
    "hashvault",
    "zergpool",
    "miningrigrentals",
    "solofury",
];

const BOTNET_HOST_KEYWORDS: &[&str] = &[
    "botnet",
    "cnc",
    "c2.",
    "-c2.",
    "irc",
    "ddos",
    "xmrig",
    "stealer",
    "emotet",
    "trickbot",
    "qakbot",
    "dridex",
    "mirai",
];

const KNOWN_MINER_PROCESSES: &[&str] = &[
    "xmrig",
    "minerd",
    "cpuminer",
    "ethminer",
    "lolminer",
    "t-rex",
    "nbminer",
    "phoenixminer",
    "teamredminer",
    "rigel",
    "bzminer",
    "srbminer",
    "gminer",
    "onezerominer",
    "wildrig",
];

fn threat_feed_cache_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_threat_feed.txt");
    base
}

fn nids_history_file_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_nids_history.json");
    base
}

pub fn allowlist_file_path() -> PathBuf {
    let mut base = std::env::temp_dir();
    base.push("rorschach_allowlist.txt");
    base
}

fn ensure_allowlist_file_exists(path: &PathBuf) {
    if !path.exists() {
        let template = "# Lista blanca local de Rorschach NIDS (una entrada por línea)\n\
                        # Podés poner IPs exactas (ej: 192.168.1.50), subredes CIDR IPv4 (ej: 10.0.0.0/24)\n\
                        # o fragmentos de dominio/host (ej: mi-servicio.local)\n";
        let _ = std::fs::write(path, template);
    }
}

pub fn load_allowlist_entries() -> Vec<String> {
    let path = allowlist_file_path();
    ensure_allowlist_file_exists(&path);
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    content
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn ip_matches_cidr_v4(ip_str: &str, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(net) = net_str.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

pub fn is_connection_allowlisted(ip: &str, resolved_host: &str, allowlist: &[String]) -> bool {
    let ip_lower = ip.trim().to_lowercase();
    let host_lower = resolved_host.trim().to_lowercase();
    let has_ptr = !host_lower.starts_with("sin registro");

    for entry in allowlist {
        if entry == &ip_lower {
            return true;
        }
        if entry.contains('/') && ip_matches_cidr_v4(&ip_lower, entry) {
            return true;
        }
        if has_ptr && entry.len() >= 3 && host_lower.contains(entry) {
            return true;
        }
    }
    false
}

fn current_unix_timestamp_str() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("TS-{}", secs)
}

pub fn load_local_threat_indicators() -> HashSet<String> {
    let path = threat_feed_cache_path();
    let Ok(content) = std::fs::read_to_string(path) else {
        return HashSet::new();
    };

    content
        .lines()
        .map(|line| line.trim().to_lowercase())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

pub fn append_nids_alerts_history(new_alerts: &[NidsAlert]) {
    if new_alerts.is_empty() {
        return;
    }

    let mut history = load_nids_alerts_history();
    for alert in new_alerts {
        let already_logged = history.iter().any(|h| {
            h.category == alert.category
                && h.remote_ip == alert.remote_ip
                && h.remote_port == alert.remote_port
                && h.reason == alert.reason
        });
        if !already_logged {
            history.insert(0, alert.clone());
        }
    }

    history.truncate(150);
    if let Ok(json) = serde_json::to_string_pretty(&history) {
        let _ = std::fs::write(nids_history_file_path(), json);
    }
}

pub fn load_nids_alerts_history() -> Vec<NidsAlert> {
    let path = nids_history_file_path();
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<NidsAlert>>(&content).unwrap_or_default()
}

pub fn clear_nids_alerts_history() -> anyhow::Result<()> {
    let path = nids_history_file_path();
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn detect_active_miner_processes(now_ts: &str) -> Vec<NidsAlert> {
    let mut alerts = Vec::new();
    let mut seen = HashSet::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let cols: Vec<String> = line
                    .split("\",\"")
                    .map(|s| s.trim_matches('"').to_string())
                    .collect();
                if cols.len() >= 2 {
                    let proc_name = cols[0].trim();
                    let pid = cols[1].trim();
                    let lower = proc_name.to_lowercase();
                    if KNOWN_MINER_PROCESSES.iter().any(|m| lower.contains(m)) {
                        let key = format!("{}:{}", lower, pid);
                        if seen.insert(key) {
                            alerts.push(NidsAlert {
                                timestamp: now_ts.to_string(),
                                category: "MINERÍA PROCESO".to_string(),
                                remote_ip: proc_name.to_string(),
                                remote_port: format!("PID {}", pid),
                                resolved_host: "Proceso local en ejecución".to_string(),
                                severity: "ALTA".to_string(),
                                reason: "Binario activo coincide con software de minería GPU/CPU"
                                    .to_string(),
                                blockable_ip: None,
                            });
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("ps").args(["-eo", "pid,comm"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let pid = parts[0];
                    let comm = parts[1];
                    let lower = comm.to_lowercase();
                    if KNOWN_MINER_PROCESSES.iter().any(|m| lower.contains(m)) {
                        let key = format!("{}:{}", lower, pid);
                        if seen.insert(key) {
                            alerts.push(NidsAlert {
                                timestamp: now_ts.to_string(),
                                category: "MINERÍA PROCESO".to_string(),
                                remote_ip: comm.to_string(),
                                remote_port: format!("PID {}", pid),
                                resolved_host: "Proceso local en ejecución".to_string(),
                                severity: "ALTA".to_string(),
                                reason: "Binario activo coincide con software de minería GPU/CPU"
                                    .to_string(),
                                blockable_ip: None,
                            });
                        }
                    }
                }
            }
        }
    }

    alerts
}

/// Evalúa conexiones externas contra feeds de botnets/atacantes, pools de minería y anomalías
pub fn evaluate_network_nids(connections: &[ActiveConnection]) -> NidsEvaluation {
    let indicators = load_local_threat_indicators();
    let allowlist = load_allowlist_entries();
    let mut alerts = Vec::new();
    let mut matched_ips = HashSet::new();
    let mut seen_keys = HashSet::new();
    let now_ts = current_unix_timestamp_str();

    alerts.extend(detect_active_miner_processes(&now_ts));

    let mut ports_per_ip: HashMap<String, HashSet<String>> = HashMap::new();
    for conn in connections {
        if is_connection_allowlisted(&conn.remote_ip, &conn.resolved_host, &allowlist) {
            continue;
        }
        ports_per_ip
            .entry(conn.remote_ip.clone())
            .or_default()
            .insert(conn.remote_port.clone());
    }

    for conn in connections {
        if is_connection_allowlisted(&conn.remote_ip, &conn.resolved_host, &allowlist) {
            continue;
        }

        let ip_lower = conn.remote_ip.to_lowercase();
        let host_lower = conn.resolved_host.to_lowercase();
        let port_num = conn.remote_port.parse::<u16>().unwrap_or(0);
        let has_ptr = !host_lower.starts_with("sin registro");

        // A) Contraste contra feeds públicos descargados (Blocklist.de, SSLBL, Feodo Tracker, URLhaus)
        let feed_hit = indicators.contains(&ip_lower)
            || (has_ptr
                && indicators
                    .iter()
                    .any(|ind| ind.len() > 4 && host_lower.contains(ind)));

        if feed_hit {
            matched_ips.insert(conn.remote_ip.clone());
            let key = format!("feed:{}", conn.remote_ip);
            if seen_keys.insert(key) {
                alerts.push(NidsAlert {
                    timestamp: now_ts.clone(),
                    category: "BOT / ATAQUE".to_string(),
                    remote_ip: conn.remote_ip.clone(),
                    remote_port: conn.remote_port.clone(),
                    resolved_host: conn.resolved_host.clone(),
                    severity: "ALTA".to_string(),
                    reason: "IP o dominio listado en feeds públicos de botnets C2 / atacantes"
                        .to_string(),
                    blockable_ip: Some(conn.remote_ip.clone()),
                });
            }
        }

        // B) Palabras clave de botnets / C2 en el host resuelto
        let botnet_host = has_ptr && BOTNET_HOST_KEYWORDS.iter().any(|kw| host_lower.contains(kw));
        if botnet_host {
            matched_ips.insert(conn.remote_ip.clone());
            let key = format!("bothost:{}:{}", conn.remote_ip, conn.remote_port);
            if seen_keys.insert(key) {
                alerts.push(NidsAlert {
                    timestamp: now_ts.clone(),
                    category: "BOT / ATAQUE".to_string(),
                    remote_ip: conn.remote_ip.clone(),
                    remote_port: conn.remote_port.clone(),
                    resolved_host: conn.resolved_host.clone(),
                    severity: "ALTA".to_string(),
                    reason: "Nombre de host asociado a infraestructura de botnet o C2".to_string(),
                    blockable_ip: Some(conn.remote_ip.clone()),
                });
            }
        }

        // C) Detección de pools de minería y puertos Stratum
        let miner_port = MINER_PORT_HINTS
            .iter()
            .find(|(p, _)| *p == port_num)
            .map(|(_, desc)| *desc);
        let miner_host = has_ptr && POOL_HOST_KEYWORDS.iter().any(|kw| host_lower.contains(kw));

        if miner_port.is_some() || miner_host {
            matched_ips.insert(conn.remote_ip.clone());
            let key = format!("miner:{}:{}", conn.remote_ip, conn.remote_port);
            if seen_keys.insert(key) {
                let reason = match (miner_port, miner_host) {
                    (Some(p_desc), true) => format!("{} + host asociado a pool de minería", p_desc),
                    (Some(p_desc), false) => p_desc.to_string(),
                    (None, true) => {
                        "Host resuelto coincide con dominio de pool de minería".to_string()
                    }
                    (None, false) => unreachable!(),
                };
                alerts.push(NidsAlert {
                    timestamp: now_ts.clone(),
                    category: "MINERÍA RED".to_string(),
                    remote_ip: conn.remote_ip.clone(),
                    remote_port: conn.remote_port.clone(),
                    resolved_host: conn.resolved_host.clone(),
                    severity: "ALTA".to_string(),
                    reason,
                    blockable_ip: Some(conn.remote_ip.clone()),
                });
            }
        }

        // D) Puertos IRC / Telnet sospechosos de bots
        if matches!(port_num, 23 | 6660..=6669) {
            matched_ips.insert(conn.remote_ip.clone());
            let key = format!("botport:{}:{}", conn.remote_ip, conn.remote_port);
            if seen_keys.insert(key) {
                alerts.push(NidsAlert {
                    timestamp: now_ts.clone(),
                    category: "COMPORTAMIENTO".to_string(),
                    remote_ip: conn.remote_ip.clone(),
                    remote_port: conn.remote_port.clone(),
                    resolved_host: conn.resolved_host.clone(),
                    severity: "MEDIA".to_string(),
                    reason: format!(
                        "Conexión por puerto {} habitual en bots IRC o sesiones sin cifrar",
                        port_num
                    ),
                    blockable_ip: Some(conn.remote_ip.clone()),
                });
            }
        }

        // E) Múltiples puertos simultáneos hacia la misma IP externa
        if let Some(ports) = ports_per_ip.get(&conn.remote_ip) {
            if ports.len() >= 4 {
                matched_ips.insert(conn.remote_ip.clone());
                let key = format!("multiport:{}", conn.remote_ip);
                if seen_keys.insert(key) {
                    alerts.push(NidsAlert {
                        timestamp: now_ts.clone(),
                        category: "COMPORTAMIENTO".to_string(),
                        remote_ip: conn.remote_ip.clone(),
                        remote_port: conn.remote_port.clone(),
                        resolved_host: conn.resolved_host.clone(),
                        severity: "MEDIA".to_string(),
                        reason: format!(
                            "Comportamiento inusual: {} puertos activos hacia la misma IP externa",
                            ports.len()
                        ),
                        blockable_ip: Some(conn.remote_ip.clone()),
                    });
                }
            }
        }
    }

    append_nids_alerts_history(&alerts);

    NidsEvaluation {
        alerts,
        matched_ips,
    }
}