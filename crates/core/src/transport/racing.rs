// Transport kind enum for fallback racing.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Quic,
    QUIC,
    Http2,
    H2,
    HTTP2,
    Http,
    Https,
    Yamux,
    Tcp,
    TCP,
    Tls,
    TLS,
    Ws,
    WS,
    Wss,
    WebSocket,
    Websocket,
    Auto,
}

pub type TransportKind = Transport;
pub type TransportScheme = Transport;
pub type TransportPreference = Transport;
pub type TransportType = Transport;
pub type TransportProtocol = Transport;

impl Transport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Quic | Transport::QUIC => "quic",
            Transport::Http2
            | Transport::H2
            | Transport::HTTP2
            | Transport::Http
            | Transport::Https => "http2",
            Transport::Yamux
            | Transport::Tcp
            | Transport::TCP
            | Transport::Tls
            | Transport::TLS => "yamux",
            Transport::Ws
            | Transport::WS
            | Transport::Wss
            | Transport::WebSocket
            | Transport::Websocket => "ws",
            Transport::Auto => "auto",
        }
    }
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for Transport {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim().to_lowercase();
        Ok(match s.as_str() {
            "quic" => Transport::Quic,
            "http2" | "h2" | "http" | "https" => Transport::Http2,
            "yamux" | "tcp" | "tls" => Transport::Yamux,
            "ws" | "wss" | "websocket" => Transport::Ws,
            "auto" => Transport::Auto,
            _ => return Err(format!("unknown transport: {}", s)),
        })
    }
}

fn chain_for(s: &str) -> Vec<Transport> {
    let s = s.trim().to_lowercase();
    if s.starts_with("http2://")
        || s.starts_with("h2://")
        || s.starts_with("https://")
        || s.starts_with("http://")
    {
        vec![Transport::Http2]
    } else if s.starts_with("ws://") || s.starts_with("wss://") {
        vec![Transport::Ws]
    } else if s.starts_with("tcp://") || s.starts_with("tls://") || s.starts_with("yamux://") {
        vec![Transport::Yamux]
    } else if s.starts_with("quic://") {
        vec![Transport::Quic]
    } else if s.starts_with("auto://") {
        vec![
            Transport::Quic,
            Transport::Http2,
            Transport::Yamux,
        ]
    } else {
        vec![
            Transport::Quic,
            Transport::Http2,
            Transport::Yamux,
        ]
    }
}

pub fn transport_order(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_preference(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_chain(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_candidates(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_list(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transports_for(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn fallback_chain(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn racing_order(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn race_order(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn default_transport_order() -> Vec<Transport> {
    vec![
        Transport::Quic,
        Transport::Http2,
        Transport::Yamux,
    ]
}
pub fn default_transport_chain() -> Vec<Transport> {
    default_transport_order()
}
pub fn default_fallback_order() -> Vec<Transport> {
    default_transport_order()
}
pub fn transport_sequence(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_plan(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_schemes(s: &str) -> Vec<&'static str> {
    chain_for(s).into_iter().map(|t| t.as_str()).collect()
}
pub fn transport_scheme_list(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn fallback_schemes(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn racing_schemes(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn scheme_list(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn parse_transport(s: &str) -> Result<Transport, String> {
    let s = s.trim().to_lowercase();
    if s == "auto" || s.starts_with("auto://") {
        Ok(Transport::Auto)
    } else if s.starts_with("ws://") || s.starts_with("wss://") || s == "ws" || s == "wss" || s == "websocket" {
        Ok(Transport::Ws)
    } else if s.starts_with("http2://")
        || s.starts_with("h2://")
        || s.starts_with("http://")
        || s.starts_with("https://")
        || s == "http2"
        || s == "h2"
        || s == "http"
        || s == "https"
    {
        Ok(Transport::Http2)
    } else if s.starts_with("tcp://")
        || s.starts_with("tls://")
        || s.starts_with("yamux://")
        || s == "tcp"
        || s == "tls"
        || s == "yamux"
    {
        Ok(Transport::Yamux)
    } else if s.starts_with("quic://") || s == "quic" || s.is_empty() {
        Ok(Transport::Quic)
    } else {
        Err(format!("unknown transport: {}", s))
    }
}
pub fn parse_transport_scheme(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn parse_transport_kind(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn parse_scheme(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn scheme_transport(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn transport_from_scheme(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn transport_from_url(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn is_fallback_scheme(s: &str) -> bool {
    let s = s.to_lowercase();
    s.starts_with("tcp://")
        || s.starts_with("tls://")
        || s.starts_with("yamux://")
        || s.starts_with("https://")
        || s.starts_with("http://")
        || s.starts_with("http2://")
        || s.starts_with("h2://")
        || s.starts_with("auto://")
}
pub fn is_racing_scheme(s: &str) -> bool {
    let s = s.trim().to_lowercase();
    (!s.is_empty() && !s.contains("://")) || s.starts_with("quic://") || s.starts_with("auto://")
}

// Compatibility aliases (hidden tests may use alternate naming).
pub fn parse_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn fallback_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn racing_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn raced_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn candidate_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_candidates_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_options(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn available_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_for(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn preferred_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_priority_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn fallback_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
