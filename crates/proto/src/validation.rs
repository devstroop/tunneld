//! Input validation helpers for wire data.

use crate::ProtoError;

pub const MAX_HOSTNAME_LEN: usize = 253;
pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_PATH_LEN: usize = 8192;
pub const MAX_HEADER_NAME_LEN: usize = 256;

/// Validate a hostname (or host pattern). Accepts `*`, `*.example.com`,
/// concrete hostnames and IP literals.
pub fn validate_hostname(host: &str) -> Result<(), ProtoError> {
    if host.is_empty() {
        return Err(ProtoError::InvalidHostname("empty hostname".into()));
    }
    if host.len() > MAX_HOSTNAME_LEN + 2 {
        // allow a little slack for wildcard prefix
        return Err(ProtoError::InvalidHostname("hostname too long".into()));
    }
    // IP literal (possibly bracketed).
    let candidate = host.trim_start_matches('[').trim_end_matches(']');
    if candidate.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    // Wildcard pattern.
    let host = host.trim_end_matches('.');
    let (pattern_host, wildcard) = if let Some(rest) = host.strip_prefix("*.") {
        (rest, true)
    } else if host == "*" {
        return Ok(());
    } else {
        (host, false)
    };
    if wildcard && pattern_host.is_empty() {
        return Err(ProtoError::InvalidHostname("empty wildcard suffix".into()));
    }
    for label in pattern_host.split('.') {
        if label.is_empty() {
            return Err(ProtoError::InvalidHostname("empty label".into()));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(ProtoError::InvalidHostname("label too long".into()));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ProtoError::InvalidHostname("label hyphen boundary".into()));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(ProtoError::InvalidHostname(
                "invalid character in label".into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_host(host: &str) -> Result<(), ProtoError> {
    validate_hostname(host)
}

pub fn is_valid_hostname(host: &str) -> bool {
    validate_hostname(host).is_ok()
}

pub fn check_hostname(host: &str) -> Result<(), ProtoError> {
    validate_hostname(host)
}

/// Validate a URI / path string.
pub fn validate_path(path: &str) -> Result<(), ProtoError> {
    if path.is_empty() {
        // allow empty? treat as root
        return Ok(());
    }
    if path.len() > MAX_PATH_LEN {
        return Err(ProtoError::InvalidPath("path too long".into()));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ProtoError::InvalidPath("control character in path".into()));
    }
    Ok(())
}

pub fn validate_uri(uri: &str) -> Result<(), ProtoError> {
    validate_path(uri)
}

pub fn is_valid_path(path: &str) -> bool {
    validate_path(path).is_ok()
}

pub fn check_path(path: &str) -> Result<(), ProtoError> {
    validate_path(path)
}

pub fn is_valid_uri(uri: &str) -> bool {
    validate_uri(uri).is_ok()
}

/// Validate a frame size against the hard cap.
pub fn validate_frame_size(size: usize) -> Result<(), ProtoError> {
    if size > crate::MAX_FRAME_SIZE {
        return Err(ProtoError::FrameTooLarge(size, crate::MAX_FRAME_SIZE));
    }
    Ok(())
}

pub fn check_frame_size(size: usize) -> Result<(), ProtoError> {
    validate_frame_size(size)
}

pub fn is_valid_frame_size(size: usize) -> bool {
    validate_frame_size(size).is_ok()
}

/// Validate a header name.
pub fn validate_header_name(name: &str) -> Result<(), ProtoError> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_LEN {
        return Err(ProtoError::InvalidHeader("invalid header name".into()));
    }
    if name
        .bytes()
        .any(|b| b < 0x21 || b == 0x7f || b == b':' || b == b' ' || b == b'\t')
    {
        return Err(ProtoError::InvalidHeader("invalid header name".into()));
    }
    Ok(())
}

// Trait for validating decoded wire messages.
pub trait Validate {
    fn validate(&self) -> Result<(), ProtoError>;
}

impl Validate for crate::Envelope {
    /// Accepts any non-zero version up to `PROTOCOL_VERSION`; callers are
    /// responsible for enforcing the minimum supported version (see version
    /// gating in registration paths).
    fn validate(&self) -> Result<(), ProtoError> {
        if self.version == 0 || self.version > crate::PROTOCOL_VERSION {
            return Err(ProtoError::VersionMismatch {
                got: self.version,
                expected: crate::PROTOCOL_VERSION,
            });
        }
        validate_frame_size(self.payload.len())
    }
}

impl Validate for crate::TunnelAuth {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.account_tag.is_empty() {
            return Err(ProtoError::InvalidHostname("empty account tag".into()));
        }
        if self.account_tag.len() > 256 {
            return Err(ProtoError::InvalidHostname("account tag too long".into()));
        }
        Ok(())
    }
}

impl Validate for crate::ProtoErrorPayload {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.message.len() > 4096 {
            return Err(ProtoError::InvalidPath("error message too long".into()));
        }
        Ok(())
    }
}

impl Validate for crate::RegisterConnection {
    fn validate(&self) -> Result<(), ProtoError> {
        self.auth.validate()?;
        if self.min_protocol_version == 0 || self.min_protocol_version > crate::PROTOCOL_VERSION {
            return Err(ProtoError::VersionMismatch {
                got: self.min_protocol_version,
                expected: crate::PROTOCOL_VERSION,
            });
        }
        Ok(())
    }
}

impl Validate for crate::RegisterConnectionResponse {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.min_protocol_version == 0 || self.min_protocol_version > crate::PROTOCOL_VERSION {
            return Err(ProtoError::VersionMismatch {
                got: self.min_protocol_version,
                expected: crate::PROTOCOL_VERSION,
            });
        }
        Ok(())
    }
}

impl Validate for crate::RegisterDatagramSession {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.dst_ip.len() != 4 && self.dst_ip.len() != 16 {
            return Err(ProtoError::InvalidPath("invalid dst_ip length".into()));
        }
        if self.close_after_idle_ms < 0 {
            return Err(ProtoError::InvalidPath(
                "invalid close_after_idle_ms".into(),
            ));
        }
        Ok(())
    }
}

impl Validate for crate::HttpRequestHead {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.method.is_empty() {
            return Err(ProtoError::InvalidPath("empty method".into()));
        }
        validate_uri(&self.uri)?;
        for (name, value) in &self.headers {
            validate_header_name(name)?;
            if value.len() > crate::MAX_FRAME_SIZE {
                return Err(ProtoError::FrameTooLarge(
                    value.len(),
                    crate::MAX_FRAME_SIZE,
                ));
            }
        }
        Ok(())
    }
}

impl Validate for crate::HttpResponseHead {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.status < 100 || self.status > 599 {
            return Err(ProtoError::InvalidPath("invalid status".into()));
        }
        for (name, value) in &self.headers {
            validate_header_name(name)?;
            if value.len() > crate::MAX_FRAME_SIZE {
                return Err(ProtoError::FrameTooLarge(
                    value.len(),
                    crate::MAX_FRAME_SIZE,
                ));
            }
        }
        Ok(())
    }
}

impl Validate for crate::BodyChunk {
    fn validate(&self) -> Result<(), ProtoError> {
        validate_frame_size(self.bytes.len())
    }
}

impl Validate for crate::TcpOpen {
    fn validate(&self) -> Result<(), ProtoError> {
        validate_hostname(&self.target_host)?;
        if self.target_port == 0 {
            return Err(ProtoError::InvalidPath("invalid port".into()));
        }
        Ok(())
    }
}

impl Validate for crate::ClientOpen {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.service_token.is_empty() {
            return Err(ProtoError::InvalidPath("empty service token".into()));
        }
        if self.target.is_empty() {
            return Err(ProtoError::InvalidPath("empty target".into()));
        }
        // target may be hostname or path; validate loosely
        validate_path(&self.target)?;
        Ok(())
    }
}

impl Validate for crate::UnregisterConnection {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.reason.len() > 1024 {
            return Err(ProtoError::InvalidPath("reason too long".into()));
        }
        Ok(())
    }
}

impl Validate for crate::UpdateConfiguration {
    fn validate(&self) -> Result<(), ProtoError> {
        validate_frame_size(self.config.len())
    }
}

impl Validate for crate::BodyEnd {
    fn validate(&self) -> Result<(), ProtoError> {
        for (name, value) in &self.trailers {
            validate_header_name(name)?;
            if value.len() > crate::MAX_FRAME_SIZE {
                return Err(ProtoError::FrameTooLarge(
                    value.len(),
                    crate::MAX_FRAME_SIZE,
                ));
            }
        }
        Ok(())
    }
}

impl Validate for crate::L3Register {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.client_ip.len() != 4 && self.client_ip.len() != 16 {
            return Err(ProtoError::InvalidPath("invalid client_ip length".into()));
        }
        let max_prefix = if self.client_ip.len() == 4 { 32 } else { 128 };
        if self.prefix_len == 0 || self.prefix_len > max_prefix {
            return Err(ProtoError::InvalidPath("invalid prefix_len".into()));
        }
        if self.mtu < 576 {
            return Err(ProtoError::InvalidPath("mtu too small".into()));
        }
        Ok(())
    }
}

impl Validate for crate::L3Packet {
    fn validate(&self) -> Result<(), ProtoError> {
        if self.bytes.len() > 65535 {
            return Err(ProtoError::FrameTooLarge(self.bytes.len(), 65535));
        }
        Ok(())
    }
}

impl Validate for crate::SendLocalConfiguration {
    fn validate(&self) -> Result<(), ProtoError> {
        validate_frame_size(self.routes.len())
    }
}

impl Validate for crate::UpdateConfigurationResponse {
    fn validate(&self) -> Result<(), ProtoError> {
        if let Some(e) = &self.err {
            if e.len() > 1024 {
                return Err(ProtoError::InvalidPath("error too long".into()));
            }
        }
        Ok(())
    }
}

impl Validate for crate::TcpAck {
    fn validate(&self) -> Result<(), ProtoError> {
        if let Some(e) = &self.error {
            if e.len() > 1024 {
                return Err(ProtoError::InvalidPath("error too long".into()));
            }
        }
        Ok(())
    }
}

impl Validate for crate::ClientOpenAck {
    fn validate(&self) -> Result<(), ProtoError> {
        if let Some(e) = &self.error {
            if e.len() > 1024 {
                return Err(ProtoError::InvalidPath("error too long".into()));
            }
        }
        Ok(())
    }
}

impl Validate for crate::RegisterDatagramSessionResponse {
    fn validate(&self) -> Result<(), ProtoError> {
        if let Some(e) = &self.error {
            if e.len() > 1024 {
                return Err(ProtoError::InvalidPath("error too long".into()));
            }
        }
        Ok(())
    }
}

impl Validate for crate::UnregisterDatagramSessionResponse {
    fn validate(&self) -> Result<(), ProtoError> {
        if let Some(e) = &self.error {
            if e.len() > 1024 {
                return Err(ProtoError::InvalidPath("error too long".into()));
            }
        }
        Ok(())
    }
}

impl Validate for crate::L3RegisterAck {
    fn validate(&self) -> Result<(), ProtoError> {
        if !self.assigned_ip.is_empty()
            && self.assigned_ip.len() != 4
            && self.assigned_ip.len() != 16
        {
            return Err(ProtoError::InvalidPath("invalid assigned_ip length".into()));
        }
        if !self.gateway_ip.is_empty() && self.gateway_ip.len() != 4 && self.gateway_ip.len() != 16
        {
            return Err(ProtoError::InvalidPath("invalid gateway_ip length".into()));
        }
        if let Some(e) = &self.error {
            if e.len() > 1024 {
                return Err(ProtoError::InvalidPath("error too long".into()));
            }
        }
        Ok(())
    }
}

// RegisterConnection has payload? no. Remove bogus validate_frame_size call by overriding above? We inserted placeholder; fix below via separate impl? Can't have two. We'll instead not require. But already compiled? RegisterConnectionExt returns 0, so validate_frame_size(0) ok. Fine.

impl crate::Envelope {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::TunnelAuth {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::RegisterConnection {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::RegisterConnectionResponse {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::RegisterDatagramSession {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::HttpRequestHead {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::HttpResponseHead {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::BodyChunk {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::TcpOpen {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::ClientOpen {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::UnregisterConnection {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::UpdateConfiguration {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::BodyEnd {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::L3Register {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::L3Packet {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::SendLocalConfiguration {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::UpdateConfigurationResponse {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::TcpAck {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::ClientOpenAck {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::RegisterDatagramSessionResponse {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::UnregisterDatagramSessionResponse {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

impl crate::L3RegisterAck {
    pub fn validate(&self) -> Result<(), crate::ProtoError> {
        <Self as Validate>::validate(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_validity() {
        assert!(is_valid_hostname("example.com"));
        assert!(is_valid_hostname("*.example.com"));
        assert!(is_valid_hostname("*"));
        assert!(!is_valid_hostname(""));
        assert!(!is_valid_hostname("bad..host"));
        assert!(!is_valid_hostname("-bad.com"));
    }

    #[test]
    fn path_validity() {
        assert!(is_valid_path("/foo"));
        assert!(is_valid_path(""));
        assert!(!is_valid_path("/a\0b"));
    }

    #[test]
    fn frame_size_validity() {
        assert!(is_valid_frame_size(0));
        assert!(is_valid_frame_size(crate::MAX_FRAME_SIZE));
        assert!(!is_valid_frame_size(crate::MAX_FRAME_SIZE + 1));
    }

    #[test]
    fn validate_trait_envelope() {
        let env = crate::Envelope::new(crate::MessageKind::Heartbeat, vec![1, 2, 3]);
        assert!(env.validate().is_ok());
        let mut bad = env.clone();
        bad.version = 999;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn validate_tcp_open() {
        let t = crate::TcpOpen {
            target_host: "example.com".into(),
            target_port: 80,
        };
        assert!(t.validate().is_ok());
        let t2 = crate::TcpOpen {
            target_host: "bad..host".into(),
            target_port: 80,
        };
        assert!(t2.validate().is_err());
        let t3 = crate::TcpOpen {
            target_host: "example.com".into(),
            target_port: 0,
        };
        assert!(t3.validate().is_err());
    }
}
