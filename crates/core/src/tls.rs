use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, ServerConfig};
use std::sync::{Arc, OnceLock};

#[cfg(feature = "dev-tls")]
pub fn dev_client_config() -> Arc<ClientConfig> {
    install_crypto();
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"tunneld/1".to_vec()];
    Arc::new(cfg)
}

#[cfg(feature = "dev-tls")]
pub fn dev_http2_client_config() -> Arc<ClientConfig> {
    install_crypto();
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

#[cfg(feature = "dev-tls")]
#[derive(Debug)]
struct NoVerifier;
#[cfg(feature = "dev-tls")]
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(feature = "dev-tls")]
pub fn dev_server_config() -> Arc<ServerConfig> {
    install_crypto();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .expect("generate dev self-signed certificate");
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"tunneld/1".to_vec()];
    Arc::new(cfg)
}

// ---------------------------------------------------------------------------
// TLS version helpers
// ---------------------------------------------------------------------------

fn post_quantum_enabled() -> bool {
    std::env::var("TUNNELD_POST_QUANTUM")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

static CRYPTO_PQ: OnceLock<bool> = OnceLock::new();

pub fn install_crypto() {
    let requested = post_quantum_enabled();
    let pq = *CRYPTO_PQ.get_or_init(|| requested);
    if pq != requested {
        tracing::warn!(
            requested_pq = requested,
            installed_pq = pq,
            "TUNNELD_POST_QUANTUM changed after crypto provider selection; using previously selected setting"
        );
    }
    if let Some(existing) = rustls::crypto::CryptoProvider::get_default() {
        // A provider is already installed; rustls does not allow replacing it.
        // Warn if its post-quantum capability does not match the requested
        // setting so the mismatch is not completely silent.
        let installed_pq = existing.kx_groups.iter().any(|g| {
            format!("{:?}", g.name()).contains("MLKEM")
                || format!("{:?}", g.name()).contains("Kyber")
        });
        if installed_pq != pq {
            tracing::warn!(
                requested_pq = pq,
                installed_pq = installed_pq,
                "crypto provider already installed with a different post-quantum setting; TUNNELD_POST_QUANTUM ignored"
            );
        }
        return;
    }
    if pq {
        if let Err(err) = rustls::crypto::aws_lc_rs::default_provider().install_default() {
            tracing::warn!(?err, "failed to install aws-lc-rs crypto provider");
        }
    } else {
        if let Err(err) = rustls::crypto::ring::default_provider().install_default() {
            tracing::warn!(?err, "failed to install ring crypto provider");
        }
    }
}

pub fn supported_versions(min: Option<&str>) -> Vec<&'static rustls::SupportedProtocolVersion> {
    install_crypto();
    match min.map(|s| s.trim()) {
        Some("1.3") | Some("TLS1.3") | Some("tls1.3") => vec![&rustls::version::TLS13],
        Some("1.2") | Some("TLS1.2") | Some("tls1.2") | None => {
            vec![&rustls::version::TLS12, &rustls::version::TLS13]
        }
        _ => vec![&rustls::version::TLS12, &rustls::version::TLS13],
    }
}

// ---------------------------------------------------------------------------
// Client (origin/client) production config: verify against CA bundle or pinned cert
// ---------------------------------------------------------------------------

pub fn client_config_with_ca(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    if let Some(p) = ca_path {
        let data = std::fs::read(p)?;
        // try PEM
        let mut reader = std::io::BufReader::new(data.as_slice());
        let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
        for c in certs {
            roots.add(c)?;
        }
    } else {
        #[cfg(feature = "webpki-roots")]
        {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    if roots.is_empty() {
        return Err(anyhow::anyhow!(
            "no CA roots configured: provide a ca_path or enable the webpki-roots feature"
        ));
    }
    let versions = supported_versions(min_version);
    let mut cfg = ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"tunneld/1".to_vec()];
    Ok(Arc::new(cfg))
}

pub fn client_config_pinned(
    pinned_cert_der: &[u8],
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    let cert = CertificateDer::from(pinned_cert_der.to_vec());
    roots.add(cert)?;
    let versions = supported_versions(min_version);
    let mut cfg = ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"tunneld/1".to_vec()];
    Ok(Arc::new(cfg))
}

pub fn client_config_with_ca_or_pinned(
    ca_path: Option<&std::path::Path>,
    pinned_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    if let Some(p) = pinned_path {
        let data = std::fs::read(p)?;
        // accept PEM or DER: try PEM first
        if let Ok(mut reader) = Ok::<_, std::io::Error>(std::io::BufReader::new(data.as_slice())) {
            let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>();
            if let Ok(certs) = certs {
                if let Some(c) = certs.into_iter().next() {
                    return client_config_pinned(c.as_ref(), min_version);
                }
            }
        }
        return client_config_pinned(&data, min_version);
    }
    client_config_with_ca(ca_path, min_version)
}

// Aliases
pub fn prod_client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}

pub fn client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}

// ---------------------------------------------------------------------------
// SNI-based cert resolver (edge)
// ---------------------------------------------------------------------------

use rustls::server::ResolvesServerCert;
use std::collections::BTreeMap;
use std::sync::RwLock;

pub struct SniCertResolver {
    inner: RwLock<CertState>,
    dir: RwLock<Option<std::path::PathBuf>>,
}

struct CertState {
    hosts: BTreeMap<String, Arc<rustls::sign::CertifiedKey>>,
    default: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl SniCertResolver {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(CertState {
                hosts: BTreeMap::new(),
                default: None,
            }),
            dir: RwLock::new(None),
        }
    }

    pub fn set_dir(&self, dir: std::path::PathBuf) {
        *self.dir.write().unwrap() = Some(dir);
    }

    pub fn insert(&self, names: &[String], key: Arc<rustls::sign::CertifiedKey>) {
        let mut g = self.inner.write().unwrap();
        for n in names {
            g.hosts.insert(n.to_lowercase(), key.clone());
        }
        if g.default.is_none() {
            g.default = Some(key);
        }
    }

    pub fn load_cert(
        &self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
        names: &[String],
    ) -> anyhow::Result<()> {
        let key = load_certified_key(cert_path, key_path)?;
        self.insert(names, key);
        Ok(())
    }

    pub fn load_dir(&self, dir: &std::path::Path) -> anyhow::Result<usize> {
        self.set_dir(dir.to_path_buf());
        // load all cert/key pairs: *.crt/*.key or *.pem
        let mut count = 0;
        if let Ok(entries) = std::fs::read_dir(dir) {
            // collect cert files
            let mut cert_files: Vec<std::path::PathBuf> = entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| {
                            e.eq_ignore_ascii_case("crt")
                                || e.eq_ignore_ascii_case("pem")
                                || e.eq_ignore_ascii_case("cer")
                        })
                        .unwrap_or(false)
                })
                .collect();
            cert_files.sort();
            for cf in cert_files {
                let stem = cf
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                // find key file
                let key_candidates = [
                    dir.join(format!("{}.key", stem)),
                    dir.join(format!("{}.pem", stem)).with_extension("key"),
                ];
                let kf = key_candidates.into_iter().find(|p| p.exists());
                let kf = match kf {
                    Some(k) => k,
                    None => continue,
                };
                // derive names from filename (host) unless wildcard? Use stem as hostname.
                let names = if stem.contains('.') || stem.starts_with('*') {
                    vec![stem.clone()]
                } else {
                    vec!["localhost".to_string()]
                };
                match self.load_cert(&cf, &kf, &names) {
                    Ok(()) => count += 1,
                    Err(e) => {
                        tracing::warn!(path = %cf.display(), error = %e, "skipping certificate that failed to load");
                    }
                }
            }
        }
        // ensure default
        let g = self.inner.read().unwrap();
        if g.default.is_none() {
            // generate self-signed? leave None; resolver returns None -> handshake fails. Better generate dev default if dev-tls.
            #[cfg(feature = "dev-tls")]
            {
                // no-op here; dev server config path separate
            }
        }
        Ok(count)
    }

    pub fn reload(&self) -> anyhow::Result<usize> {
        let dir = self.dir.read().unwrap().clone();
        if let Some(d) = dir {
            // reset
            {
                let mut g = self.inner.write().unwrap();
                g.hosts.clear();
                g.default = None;
            }
            self.load_dir(&d)
        } else {
            Ok(0)
        }
    }

    pub fn default_key(&self, key: Arc<rustls::sign::CertifiedKey>) {
        let mut g = self.inner.write().unwrap();
        if g.default.is_none() {
            g.default = Some(key);
        }
    }
}

impl std::fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniCertResolver").finish()
    }
}

impl Default for SniCertResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let host = client_hello
            .server_name()
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let g = self.inner.read().unwrap();
        // exact
        if let Some(k) = g.hosts.get(&host) {
            return Some(k.clone());
        }
        // wildcard
        if let Some(pos) = host.find('.') {
            let wildcard = format!("*.{}", &host[pos + 1..]);
            if let Some(k) = g.hosts.get(&wildcard) {
                return Some(k.clone());
            }
        }
        // try any wildcard entry
        for (kname, k) in &g.hosts {
            if let Some(suffix) = kname.strip_prefix("*.") {
                if host.ends_with(suffix)
                    && host.len() > suffix.len() + 1
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                {
                    return Some(k.clone());
                }
            }
        }
        g.default.clone()
    }
}

pub fn load_certified_key(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    install_crypto();
    let cert_file = std::fs::File::open(cert_path)?;
    let mut reader = std::io::BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    let key_file = std::fs::File::open(key_path)?;
    let mut reader = std::io::BufReader::new(key_file);
    let mut keys = rustls_pemfile::pkcs8_private_keys(&mut reader);
    let key = keys
        .next()
        .ok_or_else(|| anyhow::anyhow!("no pkcs8 key found"))??;
    let key_der = key;
    // Reuse the provider installed by install_crypto() above so that key
    // parsing cannot diverge from the active crypto provider. If, for some
    // reason, no default is installed (e.g. install failed or lost a race),
    // try installing once more before failing so library/test callers that
    // have not explicitly installed a provider still succeed.
    let provider = match rustls::crypto::CryptoProvider::get_default().cloned() {
        Some(p) => p,
        None => {
            install_crypto();
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no crypto provider could be installed"))?
        }
    };
    let certified = rustls::sign::CertifiedKey::from_der(certs, key_der.into(), &provider)?;
    Ok(Arc::new(certified))
}

pub fn server_config_with_resolver(
    resolver: Arc<SniCertResolver>,
    min_version: Option<&str>,
) -> Arc<ServerConfig> {
    install_crypto();
    let versions = supported_versions(min_version);
    let mut cfg = ServerConfig::builder_with_protocol_versions(&versions)
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"tunneld/1".to_vec()];
    Arc::new(cfg)
}

pub fn prod_server_config(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ServerConfig>> {
    let resolver = Arc::new(SniCertResolver::new());
    let key = load_certified_key(cert_path, key_path)?;
    let names = vec!["localhost".to_string()];
    resolver.insert(&names, key);
    Ok(server_config_with_resolver(resolver, min_version))
}

// Aliases
pub fn server_config(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ServerConfig>> {
    prod_server_config(cert_path, key_path, min_version)
}

pub fn make_server_config(
    resolver: Arc<SniCertResolver>,
    min_version: Option<&str>,
) -> Arc<ServerConfig> {
    server_config_with_resolver(resolver, min_version)
}

// Types aliases
pub type CertResolver = SniCertResolver;
pub type CertStore = SniCertResolver;
pub type TlsCertResolver = SniCertResolver;
pub type SniResolver = SniCertResolver;
pub type SniCertStore = SniCertResolver;

pub fn build_client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}
pub fn make_client_config(
    ca_path: Option<&std::path::Path>,
    min_version: Option<&str>,
) -> anyhow::Result<Arc<ClientConfig>> {
    client_config_with_ca(ca_path, min_version)
}
