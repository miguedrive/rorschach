use std::collections::HashSet;
use std::net::IpAddr;

pub fn validate_target_ip(
    ip: &str,
    protected_ips: &HashSet<String>,
) -> anyhow::Result<IpAddr> {
    let trimmed = ip.trim();
    let parsed: IpAddr = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("IP inválida: {}", trimmed))?;

    if parsed.is_loopback() || parsed.is_unspecified() {
        anyhow::bail!("Bloqueo denegado: no se puede bloquear loopback o 0.0.0.0 ({})", trimmed);
    }
    if protected_ips.contains(trimmed) {
        anyhow::bail!("Bloqueo denegado: {} está protegido (gateway o equipo local)", trimmed);
    }
    Ok(parsed)
}

#[cfg(target_os = "windows")]
pub fn is_elevated() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    std::process::Command::new("net")
        .args(["session"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn is_elevated() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(target_os = "windows")]
pub fn is_ip_blocked(ip: &str) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let rule_out = format!("Rorschach_Block_OUT_{}", ip.trim());
    std::process::Command::new("netsh")
        .args(["advfirewall", "firewall", "show", "rule", &format!("name={}", rule_out)])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn is_ip_blocked(ip: &str) -> bool {
    let ip = ip.trim();
    std::process::Command::new("iptables")
        .args(["-C", "OUTPUT", "-d", ip, "-j", "DROP"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn is_ip_blocked(_ip: &str) -> bool {
    false
}

#[cfg(target_os = "windows")]
pub fn set_ip_blocked(
    ip: &str,
    block: bool,
    protected_ips: &HashSet<String>,
) -> anyhow::Result<bool> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let parsed = validate_target_ip(ip, protected_ips)?;
    let ip_str = parsed.to_string();
    let rule_out = format!("Rorschach_Block_OUT_{}", ip_str);
    let rule_in = format!("Rorschach_Block_IN_{}", ip_str);

    if block {
        for (name, dir) in [(&rule_out, "out"), (&rule_in, "in")] {
            let _ = std::process::Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", name)])
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();

            let out = std::process::Command::new("netsh")
                .args([
                    "advfirewall", "firewall", "add", "rule",
                    &format!("name={}", name),
                    &format!("dir={}", dir),
                    "action=block",
                    &format!("remoteip={}", ip_str),
                    "enable=yes",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;

            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                anyhow::bail!(
                    "Error en Windows Firewall ({}): {} {}",
                    name,
                    stdout.trim(),
                    stderr.trim()
                );
            }
        }
        Ok(true)
    } else {
        for name in [&rule_out, &rule_in] {
            let _ = std::process::Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", name)])
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        Ok(false)
    }
}

#[cfg(target_os = "linux")]
pub fn set_ip_blocked(
    ip: &str,
    block: bool,
    protected_ips: &HashSet<String>,
) -> anyhow::Result<bool> {
    if !is_elevated() {
        anyhow::bail!("Se requieren privilegios de root para modificar iptables.");
    }
    let parsed = validate_target_ip(ip, protected_ips)?;
    let ip_str = parsed.to_string();

    let specs: [(&str, &str); 2] = [("OUTPUT", "-d"), ("INPUT", "-s")];
    if block {
        for (chain, flag) in specs {
            let exists = std::process::Command::new("iptables")
                .args(["-C", chain, flag, &ip_str, "-j", "DROP"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !exists {
                let out = std::process::Command::new("iptables")
                    .args(["-I", chain, "1", flag, &ip_str, "-j", "DROP"])
                    .output()?;
                if !out.status.success() {
                    anyhow::bail!(
                        "Error iptables {}: {}",
                        chain,
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
        }
        Ok(true)
    } else {
        for (chain, flag) in specs {
            let _ = std::process::Command::new("iptables")
                .args(["-D", chain, flag, &ip_str, "-j", "DROP"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        Ok(false)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn set_ip_blocked(
    _ip: &str,
    _block: bool,
    _protected_ips: &HashSet<String>,
) -> anyhow::Result<bool> {
    anyhow::bail!("Bloqueo de firewall no soportado en este sistema operativo.")
}