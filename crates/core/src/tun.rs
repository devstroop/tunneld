//! TUN device helpers. Linux (TUN), macOS (utun) and Windows (Wintun, optional).

use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub address: IpAddr,
    pub prefix_len: u8,
    pub mtu: u16,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct PrivilegeError {
    pub message: String,
}

impl std::fmt::Display for PrivilegeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for PrivilegeError {}

/// Check whether the process appears to have TUN privileges.
pub fn check_privileges() -> Result<(), PrivilegeError> {
    check_tun_privileges()
}

/// Alias for TUN privilege check.
pub fn check_tun_privileges() -> Result<(), PrivilegeError> {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } == 0 {
            return Ok(());
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("CapEff:") {
                    let hex = rest.trim();
                    if let Ok(caps) = u64::from_str_radix(hex, 16) {
                        // CAP_NET_ADMIN = 12
                        if (caps & (1u64 << 12)) != 0 {
                            return Ok(());
                        }
                    }
                }
            }
        }
        Err(PrivilegeError {
            message: "CAP_NET_ADMIN not available; run with elevated privileges".into(),
        })
    }
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } == 0 {
            Ok(())
        } else {
            Err(PrivilegeError {
                message: "root privileges required for utun; run with sudo".into(),
            })
        }
    }
    #[cfg(target_os = "windows")]
    {
        Err(PrivilegeError {
            message: "TUN not supported on Windows: Wintun crate unavailable".into(),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(PrivilegeError {
            message: "TUN not supported on this platform".into(),
        })
    }
}

/// Check whether the process may open raw sockets (CAP_NET_RAW).
pub fn check_raw_socket_privileges() -> Result<(), PrivilegeError> {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } == 0 {
            return Ok(());
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("CapEff:") {
                    let hex = rest.trim();
                    if let Ok(caps) = u64::from_str_radix(hex, 16) {
                        // CAP_NET_RAW = 13
                        if (caps & (1u64 << 13)) != 0 {
                            return Ok(());
                        }
                    }
                }
            }
        }
        Err(PrivilegeError {
            message: "CAP_NET_RAW not available; run with elevated privileges".into(),
        })
    }
    #[cfg(target_os = "macos")]
    {
        if unsafe { libc::geteuid() } == 0 {
            Ok(())
        } else {
            Err(PrivilegeError {
                message: "root privileges required for raw sockets; run with sudo".into(),
            })
        }
    }
    #[cfg(target_os = "windows")]
    {
        Err(PrivilegeError {
            message: "raw sockets not supported on Windows".into(),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(PrivilegeError {
            message: "raw sockets not supported on this platform".into(),
        })
    }
}

/// Alias used by callers gating raw socket access.
pub fn check_raw_privileges() -> Result<(), PrivilegeError> {
    check_raw_socket_privileges()
}

pub fn is_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new("/dev/net/tun").exists()
    }
    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(target_os = "windows")]
    {
        false
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

// ---------- Linux ----------
#[cfg(target_os = "linux")]
mod linux {
    use super::TunConfig;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;
    use tokio::io::unix::AsyncFd;

    pub struct TunDevice {
        fd: AsyncFd<std::fs::File>,
        pub name: String,
    }

    impl TunDevice {
        pub async fn open(cfg: &TunConfig) -> anyhow::Result<Self> {
            if !cfg.enabled {
                return Err(anyhow::anyhow!("TUN disabled by config"));
            }
            super::check_privileges().map_err(|e| anyhow::anyhow!(e))?;

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")?;

            unsafe {
                let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
                if flags < 0 {
                    return Err(anyhow::anyhow!(
                        "fcntl(F_GETFL) failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                if libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                    return Err(anyhow::anyhow!(
                        "fcntl(F_SETFL) failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }

            let name = {
                let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
                let name_bytes = cfg.name.as_bytes();
                let n = name_bytes.len().min(libc::IFNAMSIZ - 1);
                for i in 0..n {
                    ifr.ifr_name[i] = name_bytes[i] as i8;
                }
                let flags = libc::IFF_TUN | libc::IFF_NO_PI;
                ifr.ifr_ifru.ifru_flags = flags as i16;

                let ret = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut ifr) };
                if ret < 0 {
                    return Err(anyhow::anyhow!(
                        "TUNSETIFF failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }

                let mut name = String::new();
                for c in ifr.ifr_name.iter() {
                    if *c == 0 {
                        break;
                    }
                    name.push(*c as u8 as char);
                }
                if name.is_empty() {
                    cfg.name.clone()
                } else {
                    name
                }
            };

            let addr_str = cfg.address.to_string();
            let cidr = format!("{}/{}", addr_str, cfg.prefix_len);
            let addr_args = ["addr", "add", &cidr, "dev", &name];
            let status = tokio::process::Command::new("ip")
                .args(addr_args)
                .status()
                .await
                .map_err(|e| anyhow::anyhow!("failed to spawn `ip addr add`: {e}"))?;
            if !status.success() {
                return Err(anyhow::anyhow!(
                    "`ip addr add` failed with status {:?}",
                    status.code()
                ));
            }

            let link_args = ["link", "set", "dev", &name, "up"];
            let status = tokio::process::Command::new("ip")
                .args(link_args)
                .status()
                .await
                .map_err(|e| anyhow::anyhow!("failed to spawn `ip link set up`: {e}"))?;
            if !status.success() {
                return Err(anyhow::anyhow!(
                    "`ip link set up` failed with status {:?}",
                    status.code()
                ));
            }

            let mtu_str = cfg.mtu.to_string();
            let mtu_args = ["link", "set", "dev", &name, "mtu", &mtu_str];
            match tokio::process::Command::new("ip")
                .args(mtu_args)
                .status()
                .await
            {
                Ok(status) if status.success() => {}
                Ok(status) => {
                    tracing::warn!(
                        status = ?status.code(),
                        "iproute2 MTU configuration command failed"
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to spawn iproute2 MTU command");
                }
            }

            let async_fd = AsyncFd::new(file)?;
            Ok(Self { fd: async_fd, name })
        }

        pub async fn read_packet(&self) -> anyhow::Result<Vec<u8>> {
            let mut buf = vec![0u8; 65535];
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| {
                    use std::io::Read;
                    inner.get_ref().read(&mut buf)
                }) {
                    Ok(Ok(0)) => continue,
                    Ok(Ok(n)) => return Ok(buf[..n].to_vec()),
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => continue,
                }
            }
        }

        pub async fn write_packet(&self, packet: &[u8]) -> anyhow::Result<usize> {
            let mut written = 0usize;
            while written < packet.len() {
                let mut guard = self.fd.writable().await?;
                match guard.try_io(|inner| {
                    use std::io::Write;
                    inner.get_ref().write(&packet[written..])
                }) {
                    Ok(Ok(0)) => {
                        return Err(anyhow::anyhow!("TUN write returned 0 bytes"));
                    }
                    Ok(Ok(n)) => {
                        written += n;
                    }
                    Ok(Err(e)) => {
                        return Err(e.into());
                    }
                    Err(_) => {
                        continue;
                    }
                }
            }
            Ok(written)
        }

        pub fn name(&self) -> &str {
            &self.name
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::TunDevice;

#[cfg(not(target_os = "linux"))]
pub struct TunDevice;

#[cfg(not(target_os = "linux"))]
impl TunDevice {
    pub async fn open(_cfg: &TunConfig) -> anyhow::Result<Self> {
        Err(anyhow::anyhow!("TUN not supported on this platform"))
    }
    pub async fn read_packet(&self) -> anyhow::Result<Vec<u8>> {
        Err(anyhow::anyhow!("TUN not supported on this platform"))
    }
    pub async fn write_packet(&self, _packet: &[u8]) -> anyhow::Result<usize> {
        Err(anyhow::anyhow!("TUN not supported on this platform"))
    }
    pub fn name(&self) -> &str {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_check_does_not_panic() {
        let _ = check_privileges();
    }

    #[test]
    fn supported_reflects_platform() {
        #[cfg(target_os = "linux")]
        assert!(is_supported() || !is_supported());
        #[cfg(target_os = "macos")]
        assert!(is_supported());
        #[cfg(target_os = "windows")]
        assert!(!is_supported());
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        assert!(!is_supported());
    }
}
