use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    WiFi,
    Ethernet,
    Unknown,
}

impl LinkType {
    pub fn as_ui_str(self) -> &'static str {
        match self {
            LinkType::WiFi => "Wi-Fi",
            LinkType::Ethernet => "Ethernet",
            LinkType::Unknown => "Desconocido",
        }
    }
}

pub fn normalize_mac(mac: &str) -> String {
    mac.trim()
        .to_ascii_uppercase()
        .replace('-', ":")
}

/// Detecta si el segundo nibble hexadecimal indica MAC administrada localmente (LAA / aleatoria).
pub fn is_locally_administered_mac(mac: &str) -> bool {
    let norm = normalize_mac(mac);
    let Some(second_hex) = norm.chars().nth(1) else {
        return false;
    };
    matches!(
        second_hex.to_ascii_uppercase(),
        '2' | '3' | '6' | '7' | 'A' | 'B' | 'E' | 'F'
    )
}

/// Lookup OUI compacto y offline (ampliable con un archivo IEEE `oui.csv` / `nmap-mac-prefixes`).
pub fn lookup_mac_vendor(mac: &str) -> String {
    let norm = normalize_mac(mac);
    let prefix: String = norm.split(':').take(3).collect::<Vec<_>>().join(":");

    if prefix.is_empty() || norm == "00:00:00:00:00:00" {
        return "Sin MAC".to_string();
    }

    if is_locally_administered_mac(&norm) {
        return "MAC Aleatoria / Privada (LAA)".to_string();
    }

    match prefix.as_str() {
        "D4:5D:64" => "ASUSTek / Board".to_string(),
        "FC:EC:DA" | "74:83:C2" | "F4:92:BF" | "24:5A:4C" | "E4:38:83" => "Ubiquiti".to_string(),
        "48:A9:8A" | "CC:2D:E0" | "08:55:31" | "D4:CA:6D" | "64:D1:54" => "MikroTik".to_string(),
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" | "2C:CF:67" => "Raspberry Pi".to_string(),
        "00:50:56" | "00:0C:29" | "00:1C:14" => "VMware".to_string(),
        "00:15:5D" => "Microsoft Hyper-V".to_string(),
        "52:54:00" => "QEMU / KVM".to_string(),
        "3C:5A:B4" | "F4:F5:D8" | "54:60:09" => "Google".to_string(),
        "A4:83:E7" | "AC:DE:48" | "F0:18:98" | "88:66:A5" => "Apple".to_string(),
        "30:B5:C2" | "50:C7:BF" | "60:32:B1" | "98:DA:C4" => "TP-Link".to_string(),
        "00:11:32" | "00:11:33" => "Synology".to_string(),
        "24:4B:FE" | "10:7B:44" | "2C:56:DC" => "ASUS".to_string(),
        "F8:75:A4" | "54:E1:AD" | "9C:5C:8E" => "Intel Corporate".to_string(),
        "00:1B:21" | "68:05:CA" | "A0:36:9F" => "Intel NIC".to_string(),
        "70:85:C2" | "A8:A1:59" => "ASRock".to_string(),
        "D8:CB:8A" | "18:C0:4D" => "Micro-Star (MSI)".to_string(),
        "74:D4:35" | "B4:2E:99" => "GIGA-BYTE".to_string(),
        "00:08:9B" => "QNAP".to_string(),
        "00:1A:2B" => "Ayecom / NAS".to_string(),
        _ => format!("OUI {}", prefix),
    }
}

/// Infiere el medio de enlace para un host LAN.
/// `default_wireless_fallback`: true si tu red/escaneo en `wlan0` asume Wi-Fi cuando no hay indicio Ethernet.
pub fn infer_link_type(
    mac: &str,
    hostname: &str,
    label: &str,
    is_gateway: bool,
    is_self: bool,
    self_is_wifi: Option<bool>,
    wireless_macs: Option<&HashSet<String>>,
    default_wireless_fallback: bool,
) -> LinkType {
    let norm_mac = normalize_mac(mac).to_ascii_lowercase();

    if let Some(wl) = wireless_macs {
        if wl.contains(&norm_mac) {
            return LinkType::WiFi;
        }
    }

    if is_self {
        return match self_is_wifi {
            Some(true) => LinkType::WiFi,
            Some(false) => LinkType::Ethernet,
            None => LinkType::Unknown,
        };
    }

    if is_gateway {
        return LinkType::Ethernet;
    }

    let hay = format!("{} {}", hostname, label).to_ascii_lowercase();
    let eth_hints = [
        "switch", "mikrotik", "ubiquiti", "unifi", "nas", "synology", "qnap",
        "proxmox", "esxi", "printer", "hp-", "brother", "eth", "server", "gateway",
    ];
    if eth_hints.iter().any(|k| hay.contains(k)) {
        return LinkType::Ethernet;
    }

    let wifi_hints = [
        "iphone", "android", "galaxy", "pixel", "ipad", "watch", "esp", "sonoff",
        "tuya", "shelly", "chromecast", "echo", "wifi", "wlan", "ap-", "mesh",
    ];
    if wifi_hints.iter().any(|k| hay.contains(k)) || is_locally_administered_mac(mac) {
        return LinkType::WiFi;
    }

    if default_wireless_fallback {
        LinkType::WiFi
    } else {
        LinkType::Unknown
    }
}