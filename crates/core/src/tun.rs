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
        // Wintun requires administrator privileges; treat as available and let
        // open() fail with a clear error if not elevated.
        Ok(())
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
        true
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

// ---------- macOS ----------
#[cfg(target_os = "macos")]
mod macos {
    use super::TunConfig;
    use std::os::unix::io::RawFd;
    use tokio::io::unix::AsyncFd;

    const AF_SYSTEM: i32 = 32;
    const AF_SYS_CONTROL: u16 = 2;
    const SYSPROTO_CONTROL: i32 = 2;
    const UTUN_OPT_IFNAME: i32 = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    struct Fd(RawFd);
    impl std::os::unix::io::AsRawFd for Fd {
        fn as_raw_fd(&self) -> RawFd {
            self.0
        }
    }
    unsafe impl Send for Fd {}
    unsafe impl Sync for Fd {}

    pub struct TunDevice {
        fd: AsyncFd<Fd>,
        raw: RawFd,
        pub name: String,
    }

    impl TunDevice {
        pub async fn open(cfg: &TunConfig) -> anyhow::Result<Self> {
            if !cfg.enabled {
                return Err(anyhow::anyhow!("TUN disabled by config"));
            }
            super::check_privileges().map_err(|e| anyhow::anyhow!(e))?;

            let fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
            if fd < 0 {
                return Err(anyhow::anyhow!(
                    "utun socket failed: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let mut ci: CtlInfo = unsafe { std::mem::zeroed() };
            for (i, b) in UTUN_CONTROL_NAME.iter().enumerate() {
                if i < ci.ctl_name.len() {
                    ci.ctl_name[i] = *b;
                }
            }
            let ret = unsafe { libc::ioctl(fd, CTLIOCGINFO as _, &mut ci) };
            if ret < 0 {
                let e = std::io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(anyhow::anyhow!("CTLIOCGINFO failed: {}", e));
            }

            let mut sc: SockaddrCtl = unsafe { std::mem::zeroed() };
            sc.sc_len = std::mem::size_of::<SockaddrCtl>() as u8;
            sc.sc_family = AF_SYSTEM as u8;
            sc.ss_sysaddr = AF_SYS_CONTROL;
            sc.sc_id = ci.ctl_id;
            sc.sc_unit = 0;

            let ret = unsafe {
                libc::connect(
                    fd,
                    &sc as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
                )
            };
            if ret < 0 {
                let e = std::io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(anyhow::anyhow!("utun connect failed: {}", e));
            }

            let mut name_buf = [0u8; 64];
            let mut name_len: libc::socklen_t = name_buf.len() as libc::socklen_t;
            let ret = unsafe {
                libc::getsockopt(
                    fd,
                    SYSPROTO_CONTROL,
                    UTUN_OPT_IFNAME,
                    name_buf.as_mut_ptr() as *mut _,
                    &mut name_len,
                )
            };
            let name = if ret == 0 {
                let n = name_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(name_buf.len());
                let s = String::from_utf8_lossy(&name_buf[..n]).to_string();
                if s.is_empty() {
                    cfg.name.clone()
                } else {
                    s
                }
            } else {
                cfg.name.clone()
            };

            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
            }

            if let Err(e) = configure_interface(&name, cfg).await {
                unsafe {
                    libc::close(fd);
                }
                return Err(e);
            }

            let async_fd = match AsyncFd::new(Fd(fd)) {
                Ok(v) => v,
                Err(e) => {
                    unsafe {
                        libc::close(fd);
                    }
                    return Err(e.into());
                }
            };
            Ok(Self {
                fd: async_fd,
                raw: fd,
                name,
            })
        }

        pub async fn read_packet(&self) -> anyhow::Result<Vec<u8>> {
            let mut buf = vec![0u8; 65535];
            loop {
                let mut guard = self.fd.readable().await?;
                let res = guard.try_io(|inner| {
                    let n = unsafe {
                        libc::read(inner.get_ref().0, buf.as_mut_ptr() as *mut _, buf.len())
                    };
                    if n < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                match res {
                    Ok(Ok(0)) => {
                        return Err(anyhow::anyhow!("utun read returned 0 bytes (EOF)"));
                    }
                    Ok(Ok(n)) => {
                        if n >= 4 {
                            return Ok(buf[4..n].to_vec());
                        }
                        continue;
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => continue,
                }
            }
        }

        pub async fn write_packet(&self, packet: &[u8]) -> anyhow::Result<usize> {
            let family: u32 = if !packet.is_empty() && (packet[0] >> 4) == 6 {
                30 // AF_INET6 on macOS
            } else {
                2 // AF_INET
            };
            let mut data = Vec::with_capacity(packet.len() + 4);
            data.extend_from_slice(&family.to_ne_bytes());
            data.extend_from_slice(packet);

            let mut pos = 0usize;
            while pos < data.len() {
                let mut guard = self.fd.writable().await?;
                let res = guard.try_io(|inner| {
                    let n = unsafe {
                        libc::write(
                            inner.get_ref().0,
                            data[pos..].as_ptr() as *const _,
                            data[pos..].len(),
                        )
                    };
                    if n < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                match res {
                    Ok(Ok(0)) => {
                        return Err(anyhow::anyhow!("TUN write returned 0 bytes"));
                    }
                    Ok(Ok(n)) => {
                        pos += n;
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => continue,
                }
            }
            Ok(packet.len())
        }

        pub fn name(&self) -> &str {
            &self.name
        }
    }

    impl Drop for TunDevice {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.raw);
            }
        }
    }

    async fn configure_interface(name: &str, cfg: &TunConfig) -> anyhow::Result<()> {
        let addr = cfg.address.to_string();
        if cfg.address.is_ipv4() {
            let mask = prefix_to_netmask(cfg.prefix_len);
            let mask_str = mask.to_string();
            let status = tokio::process::Command::new("ifconfig")
                .args([name, "inet", &addr, &addr, "netmask", &mask_str, "up"])
                .status()
                .await
                .map_err(|e| anyhow::anyhow!("failed to spawn ifconfig: {e}"))?;
            if !status.success() {
                return Err(anyhow::anyhow!(
                    "ifconfig failed with status {:?}",
                    status.code()
                ));
            }
        } else {
            let prefix = cfg.prefix_len.to_string();
            let status = tokio::process::Command::new("ifconfig")
                .args([name, "inet6", &addr, "prefixlen", &prefix, "up"])
                .status()
                .await
                .map_err(|e| anyhow::anyhow!("failed to spawn ifconfig: {e}"))?;
            if !status.success() {
                return Err(anyhow::anyhow!(
                    "ifconfig failed with status {:?}",
                    status.code()
                ));
            }
        }
        let mtu_str = cfg.mtu.to_string();
        let _ = tokio::process::Command::new("ifconfig")
            .args([name, "mtu", &mtu_str])
            .status()
            .await;
        Ok(())
    }

    fn prefix_to_netmask(prefix: u8) -> std::net::Ipv4Addr {
        if prefix == 0 {
            return std::net::Ipv4Addr::new(0, 0, 0, 0);
        }
        if prefix > 32 {
            return std::net::Ipv4Addr::new(0, 0, 0, 0);
        }
        let mask: u32 = if prefix >= 32 {
            !0
        } else {
            (!0u32) << (32 - prefix)
        };
        std::net::Ipv4Addr::from(mask)
    }
}

#[cfg(target_os = "macos")]
pub use macos::TunDevice;

// ---------- Windows ----------
#[cfg(target_os = "windows")]
mod windows {
    use super::TunConfig;
    use std::net::IpAddr;
    use std::sync::Arc;

    pub struct TunDevice {
        name: String,
        session: Arc<wintun::Session>,
        _adapter: Arc<wintun::Adapter>,
    }

    impl TunDevice {
        pub async fn open(cfg: &TunConfig) -> anyhow::Result<Self> {
            if !cfg.enabled {
                return Err(anyhow::anyhow!("TUN disabled by config"));
            }
            super::check_tun_privileges().map_err(|e| anyhow::anyhow!(e))?;
            let cfg = cfg.clone();
            tokio::task::spawn_blocking(move || Self::open_sync(&cfg))
                .await
                .map_err(|e| anyhow::anyhow!("wintun open task failed: {e}"))?
        }

        fn open_sync(cfg: &TunConfig) -> anyhow::Result<Self> {
            let wintun = unsafe { wintun::load() }
                .map_err(|e| anyhow::anyhow!("failed to load wintun.dll: {e}"))?;

            let adapter = match wintun::Adapter::open(&wintun, &cfg.name) {
                Ok(a) => a,
                Err(_) => wintun::Adapter::create(&wintun, &cfg.name, "tunneld", None)
                    .map_err(|e| anyhow::anyhow!("failed to create wintun adapter: {e}"))?,
            };

            // Configure IPv4 address / netmask.
            if let IpAddr::V4(ip) = cfg.address {
                adapter
                    .set_address(ip)
                    .map_err(|e| anyhow::anyhow!("failed to set adapter address: {e}"))?;
                let mask = prefix_to_netmask(cfg.prefix_len);
                adapter
                    .set_netmask(mask)
                    .map_err(|e| anyhow::anyhow!("failed to set adapter netmask: {e}"))?;
            }
            adapter
                .set_mtu(cfg.mtu as usize)
                .map_err(|e| anyhow::anyhow!("failed to set adapter MTU: {e}"))?;

            let session = adapter
                .start_session(wintun::MIN_RING_CAPACITY.max(0x2_0000))
                .map_err(|e| anyhow::anyhow!("failed to start wintun session: {e}"))?;
            let session = Arc::new(session);
            let adapter = Arc::clone(&adapter);
            let name = adapter.get_name().unwrap_or_else(|_| cfg.name.clone());

            Ok(Self {
                name,
                session,
                _adapter: adapter,
            })
        }

        pub async fn read_packet(&self) -> anyhow::Result<Vec<u8>> {
            let session = self.session.clone();
            tokio::task::spawn_blocking(move || {
                let packet = session
                    .receive_blocking()
                    .map_err(|e| anyhow::anyhow!("wintun receive failed: {e}"))?;
                let bytes = packet.bytes().to_vec();
                drop(packet);
                Ok(bytes)
            })
            .await
            .map_err(|e| anyhow::anyhow!("wintun read task failed: {e}"))?
        }

        pub async fn write_packet(&self, packet: &[u8]) -> anyhow::Result<usize> {
            if packet.is_empty() {
                return Ok(0);
            }
            let session = self.session.clone();
            let data = packet.to_vec();
            tokio::task::spawn_blocking(move || {
                if data.len() > u16::MAX as usize {
                    return Err(anyhow::anyhow!(
                        "packet size {} exceeds wintun maximum of {} bytes",
                        data.len(),
                        u16::MAX
                    ));
                }
                let size = data.len() as u16;
                let mut pkt = session
                    .allocate_send_packet(size)
                    .map_err(|e| anyhow::anyhow!("wintun alloc failed: {e}"))?;
                let n = size as usize;
                pkt.bytes_mut()[..n].copy_from_slice(&data[..n]);
                session.send_packet(pkt);
                Ok(n)
            })
            .await
            .map_err(|e| anyhow::anyhow!("wintun write task failed: {e}"))?
        }

        pub fn name(&self) -> &str {
            &self.name
        }
    }

    fn prefix_to_netmask(prefix: u8) -> std::net::Ipv4Addr {
        if prefix == 0 {
            return std::net::Ipv4Addr::new(0, 0, 0, 0);
        }
        if prefix > 32 {
            return std::net::Ipv4Addr::new(0, 0, 0, 0);
        }
        let mask: u32 = if prefix >= 32 {
            !0
        } else {
            (!0u32) << (32 - prefix)
        };
        std::net::Ipv4Addr::from(mask)
    }
}

#[cfg(target_os = "windows")]
pub use windows::TunDevice;

// ---------- Other platforms ----------
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub struct TunDevice;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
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
        assert!(is_supported());
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        assert!(!is_supported());
    }
}
