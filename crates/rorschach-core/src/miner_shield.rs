use crate::ActiveConnection;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinerDetection {
    pub kind: String,        // "RED / POOL" o "PROCESO"
    pub target: String,      // IP:Puerto o Nombre (PID)
    pub detail: String,      // Host resuelto o ruta del ejecutable
    pub severity: String,    // "ALTA" o "MEDIA"
    pub reason: String,
    pub blockable_ip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MinerShieldReport {
    pub detections: Vec<MinerDetection>,
    pub flagged_ips: HashSet<String>,
}

const MINER_PORT_HINTS: &[(u16, &str)] = &[
    (3333, "Puerto Stratum típico de minería (3333)"),
    (4444, "Puerto Stratum / shell alternativo común en mineros (4444)"),
    (5555, "Puerto Stratum / pool de minería (5555)"),
    (7777, "Puerto de pool / nodo de minería (7777)"),
    (14444, "Puerto Stratum TLS/SSL común en mineros (14444)"),
    (45560, "Puerto habitual de pools Monero/RandomX (45560)"),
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
];

const KNOWN_MINER_PROCESS_NAMES: &[&str] = &[
    "xmrig",
    "minerd",
    "cpuminer",
    "ethminer",
    "lolminer",
    "t-rex",
    "trex",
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

#[cfg(target_os = "windows")]
fn hidden_command(program: &str) -> Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Evalúa conexiones activas buscando indicios de pools de minería o tráfico Stratum
pub fn scan_connections_for_miners(connections: &[ActiveConnection]) -> MinerShieldReport {
    let mut detections = Vec::new();
    let mut flagged_ips = HashSet::new();
    let mut seen = HashSet::new();

    for conn in connections {
        let host_lower = conn.resolved_host.to_lowercase();
        let port_num = conn.remote_port.parse::<u16>().unwrap_or(0);

        let port_match = MINER_PORT_HINTS
            .iter()
            .find(|(p, _)| *p == port_num)
            .map(|(_, r)| *r);

        let host_match = POOL_HOST_KEYWORDS
            .iter()
            .any(|kw| !host_lower.starts_with("sin registro") && host_lower.contains(kw));

        if port_match.is_some() || host_match {
            flagged_ips.insert(conn.remote_ip.clone());
            let key = format!("net:{}:{}", conn.remote_ip, conn.remote_port);
            if seen.insert(key) {
                let reason = match (port_match, host_match) {
                    (Some(pr), true) => format!("{} + dominio/host asociado a pool", pr),
                    (Some(pr), false) => pr.to_string(),
                    (None, true) => {
                        "Nombre de host coincide con palabra clave de pool de minería".to_string()
                    }
                    (None, false) => unreachable!(),
                };

                detections.push(MinerDetection {
                    kind: "RED / POOL".to_string(),
                    target: format!("{}:{}", conn.remote_ip, conn.remote_port),
                    detail: conn.resolved_host.clone(),
                    severity: if host_match { "ALTA" } else { "MEDIA" }.to_string(),
                    reason,
                    blockable_ip: Some(conn.remote_ip.clone()),
                });
            }
        }
    }

    MinerShieldReport {
        detections,
        flagged_ips,
    }
}

/// Lista procesos activos y detecta binarios con nombres conocidos de mineros o rutas sospechosas
pub fn scan_processes_for_miners() -> Vec<MinerDetection> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(output) = hidden_command("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let cols: Vec<String> = line
                    .split("\",\"")
                    .map(|s| s.trim_matches('"').to_string())
                    .collect();
                if cols.len() >= 2 {
                    let proc_name = cols[0].trim();
                    let pid = cols[1].trim();
                    let name_lower = proc_name.to_lowercase();

                    if KNOWN_MINER_PROCESS_NAMES
                        .iter()
                        .any(|m| name_lower.contains(m))
                    {
                        let key = format!("proc:{}:{}", name_lower, pid);
                        if seen.insert(key) {
                            found.push(MinerDetection {
                                kind: "PROCESO".to_string(),
                                target: format!("{} (PID {})", proc_name, pid),
                                detail: "Proceso activo detectado vía tasklist".to_string(),
                                severity: "ALTA".to_string(),
                                reason: "Nombre de proceso coincide con minero conocido".to_string(),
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
        if let Ok(output) = Command::new("ps").args(["-eo", "pid,comm,args"]).output() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines().skip(1) {
                let line_trim = line.trim();
                let lower = line_trim.to_lowercase();
                if KNOWN_MINER_PROCESS_NAMES.iter().any(|m| lower.contains(m)) {
                    let parts: Vec<&str> = line_trim.split_whitespace().collect();
                    let pid = parts.first().copied().unwrap_or("?");
                    let comm = parts.get(1).copied().unwrap_or("proceso");
                    let key = format!("proc:{}:{}", comm, pid);
                    if seen.insert(key) {
                        found.push(MinerDetection {
                            kind: "PROCESO".to_string(),
                            target: format!("{} (PID {})", comm, pid),
                            detail: line_trim.chars().take(120).collect(),
                            severity: "ALTA".to_string(),
                            reason: "Proceso activo coincide con minero conocido".to_string(),
                            blockable_ip: None,
                        });
                    }
                }
            }
        }
    }

    found
}