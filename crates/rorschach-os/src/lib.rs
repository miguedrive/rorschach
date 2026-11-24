use anyhow::{anyhow, Result};
use std::net::IpAddr;
use std::process::Command;

/// Verifica que la IP sea segura de bloquear (evita autobloqueos o cortar el router)
pub fn validate_safe_target(target_ip: IpAddr) -> Result<()> {
    if target_ip.is_loopback() || target_ip.is_unspecified() {
        return Err(anyhow!("Seguridad: No se permite bloquear direcciones locales del sistema."));
    }

    if let Ok(gateway) = default_net::get_default_gateway() {
        if gateway.ip_addr == target_ip {
            return Err(anyhow!("Seguridad: Bloquear el router ({}) cortaría tu conexión a internet.", target_ip));
        }
    }

    for iface in default_net::get_interfaces() {
        for ipv4 in iface.ipv4 {
            if IpAddr::V4(ipv4.addr) == target_ip {
                return Err(anyhow!("Seguridad: No podés bloquear tu propia dirección IP."));
            }
        }
    }

    Ok(())
}

/// Bloquea una IP en el firewall nativo del sistema operativo
pub fn block_ip(ip: IpAddr) -> Result<()> {
    validate_safe_target(ip)?;

    #[cfg(target_os = "linux")]
    {
        // Crea una tabla dedicada 'rorschach' en nftables para no tocar reglas previas del usuario
        let _ = Command::new("nft").args(["add", "table", "inet", "rorschach"]).output();
        let _ = Command::new("nft")
            .args([
                "add", "chain", "inet", "rorschach", "input",
                "{ type filter hook input priority 0 ; policy accept ; }",
            ])
            .output();

        let status = Command::new("nft")
            .args(["add", "rule", "inet", "rorschach", "input", "ip", "saddr", &ip.to_string(), "drop"])
            .status()?;

        if !status.success() {
            return Err(anyhow!("No se pudo aplicar la regla en nftables (¿ejecutaste con sudo?)"));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let rule_name = format!("Rorschach_Block_{}", ip);
        let status = Command::new("netsh")
            .args([
                "advfirewall", "firewall", "add", "rule",
                &format!("name={}", rule_name),
                "dir=in", "action=block",
                &format!("remoteip={}", ip),
            ])
            .status()?;

        if !status.success() {
            return Err(anyhow!("No se pudo agregar la regla en Windows Firewall (¿ejecutaste como Administrador?)"));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(anyhow!("Sistema operativo aún no soportado para reglas de firewall."))
    }
}

/// Desbloquea una IP previamente bloqueada por Rorschach
pub fn unblock_ip(ip: IpAddr) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // En Linux eliminamos la tabla completa si se limpia o manejamos handles
        let _ = Command::new("nft").args(["flush", "table", "inet", "rorschach"]).status()?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let rule_name = format!("Rorschach_Block_{}", ip);
        let _ = Command::new("netsh")
            .args([
                "advfirewall", "firewall", "delete", "rule",
                &format!("name={}", rule_name),
            ])
            .status()?;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Ok(())
    }
}