//! Offline algorithm-agile release verification profile for explicit updates (#187).
//!
//! Keeps transfer security (`curl` TLS minimum), GitHub build provenance, and
//! independently anchored owner-root signatures distinct. Performs real native
//! pure-Rust FIPS 204 `ML-DSA-87` (`fips204`) and RFC 8032 `Ed25519`
//! (`ed25519-compact`) cryptographic verification offline with zero networking,
//! zero sockets, zero FFI, and `#![forbid(unsafe_code)]`.
//!
//! Production signing keys are not embedded here; an operator or future release
//! channel supplies an independently distributed [`TrustRootBundle`].
//! [`verify_release_manifest`] uses [`NativeCryptoVerifier`] by default and
//! enforces RFC 10073 section 9.3 key separation unconditionally. An explicit
//! fail-closed [`UnavailableCryptoBackend`] stub remains available for negative
//! testing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::process::{Command, Stdio};

use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::release::{Version, archive_name};
use crate::platform::self_update::TLS_MINIMUM;
use crate::report::try_parse_timestamp_order;

/// Versioned schema for an offline signed release manifest.
pub const RELEASE_MANIFEST_SCHEMA: &str = "privr.release-manifest.v1";
/// Versioned schema for an independently distributed owner trust-root bundle.
pub const TRUST_ROOTS_SCHEMA: &str = "privr.trust-roots.v1";
/// Canonical repository bound into every signed manifest.
pub const REPOSITORY: &str = "blisspixel/privr";
/// Maximum manifest or trust-root document size accepted in memory (256 KiB).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// Canonical Ed25519 public key length in bytes (RFC 8032).
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;
/// Canonical Ed25519 signature length in bytes (RFC 8032).
pub const ED25519_SIGNATURE_BYTES: usize = 64;
/// Canonical FIPS 204 ML-DSA-87 (CNSA 2.0 Category 5) public key length in bytes.
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2_592;
/// Canonical FIPS 204 ML-DSA-87 (CNSA 2.0 Category 5) signature length in bytes.
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;
/// Fixed FIPS 204 ML-DSA-87 domain-separation context bound into every release signature.
pub const ML_DSA_87_SIGNING_CONTEXT: &[u8] = b"privr.release-manifest.v1";

/// Minimum TLS version enforced on system `curl` invocations for release updates.
pub const UPDATE_TLS_MINIMUM: &str = TLS_MINIMUM.1;

/// Supported signature algorithms for release authenticity verification.
///
/// Unknown algorithm names fail closed during JSON deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl SignatureAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PUBLIC_KEY_BYTES,
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_BYTES,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SIGNATURE_BYTES,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_BYTES,
        }
    }
}

/// Release verification policy profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationProfile {
    /// Legacy checksum-only mode (SHA-256 over HTTPS); does not claim
    /// independent owner-root signature authentication.
    LegacyChecksumOnly,
    /// Dual-anchor hybrid profile requiring BOTH a valid Ed25519 signature and
    /// a valid FIPS 204 ML-DSA-87 signature plus SHA-256, SHA-384, and SHA-512.
    DualAnchorHybrid,
    /// Post-quantum strict profile requiring a valid FIPS 204 ML-DSA-87
    /// signature plus SHA-384 and SHA-512 (CNSA 2.0 digest strength).
    PostQuantumStrict,
}

/// Optional GitHub build provenance check status, kept explicitly separate from
/// independent owner-root signature verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProvenanceEvidence {
    Verified {
        workflow: String,
        source_commit: String,
    },
    NotChecked,
    Failed {
        reason: String,
    },
}

/// Algorithm-agile cryptographic digests for a release archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDigests {
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
}

/// One detached signature entry over [`canonical_signing_payload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSignature {
    pub key_id: String,
    pub algorithm: SignatureAlgorithm,
    pub signature_hex: String,
}

/// Signed offline release manifest binding exact release metadata and digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema: String,
    pub repository: String,
    pub version: String,
    pub tag: String,
    pub source_commit: String,
    pub target: String,
    pub archive_name: String,
    pub archive_size: u64,
    pub digests: ArtifactDigests,
    pub issued_at: String,
    pub expires_at: String,
    pub manifest_epoch: u64,
    #[serde(default)]
    pub signatures: Vec<ManifestSignature>,
}

/// One independently distributed public trust-root key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootKey {
    pub key_id: String,
    pub algorithm: SignatureAlgorithm,
    pub public_key_hex: String,
    pub not_before: String,
    pub not_after: String,
}

/// Independently distributed owner trust-root bundle with revocation and
/// anti-rollback policy floors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootBundle {
    pub schema: String,
    pub bundle_epoch: u64,
    pub min_version: String,
    pub min_manifest_epoch: u64,
    pub roots: Vec<TrustRootKey>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
}

/// Honest summary of the local verification outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReceipt {
    pub profile: VerificationProfile,
    pub repository: String,
    pub version: String,
    pub tag: String,
    pub source_commit: String,
    pub target: String,
    pub archive_name: String,
    pub archive_size: u64,
    pub manifest_epoch: u64,
    pub verified_digests: Vec<String>,
    pub verified_algorithms: Vec<SignatureAlgorithm>,
    pub verified_key_ids: Vec<String>,
    pub verifier_backend: &'static str,
    pub independent_root_authenticated: bool,
    pub provenance: ProvenanceEvidence,
    pub transport_tls_minimum: &'static str,
    pub transport_pq_kex_verified: bool,
    pub fips_validation_claimed: bool,
}

/// Error returned by a cryptographic [`SignatureBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendVerifyError {
    /// Host lacks a supported verifier for the requested algorithm (fail closed).
    Unavailable(String),
    /// Cryptographic signature verification failed.
    InvalidSignature,
}

impl fmt::Display for BackendVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(detail) => write!(f, "signature backend unavailable: {detail}"),
            Self::InvalidSignature => f.write_str("signature verification failed"),
        }
    }
}

/// Cryptographic signature verification backend.
pub trait SignatureBackend {
    fn backend_name(&self) -> &'static str {
        "custom"
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), BackendVerifyError>;
}

/// Native pure-Rust offline cryptographic verifier supporting RFC 8032 `Ed25519`
/// (`ed25519-compact`) and FIPS 204 `ML-DSA-87` (`fips204`).
///
/// Performs zero networking, zero FFI, and claims no FIPS 140 module validation.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeCryptoVerifier;

impl SignatureBackend for NativeCryptoVerifier {
    fn backend_name(&self) -> &'static str {
        "native-fips204-mldsa87-ed25519"
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), BackendVerifyError> {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                if public_key.len() != ED25519_PUBLIC_KEY_BYTES
                    || public_key.iter().all(|&b| b == 0)
                {
                    return Err(BackendVerifyError::InvalidSignature);
                }
                let pk = ed25519_compact::PublicKey::from_slice(public_key)
                    .map_err(|_| BackendVerifyError::InvalidSignature)?;
                let sig = ed25519_compact::Signature::from_slice(signature)
                    .map_err(|_| BackendVerifyError::InvalidSignature)?;
                pk.verify(message, &sig)
                    .map_err(|_| BackendVerifyError::InvalidSignature)
            }
            SignatureAlgorithm::MlDsa87 => {
                let pk_arr: [u8; ML_DSA_87_PUBLIC_KEY_BYTES] = public_key
                    .try_into()
                    .map_err(|_| BackendVerifyError::InvalidSignature)?;
                if pk_arr[..32].iter().all(|&b| b == 0) {
                    return Err(BackendVerifyError::InvalidSignature);
                }
                let sig_arr: [u8; ML_DSA_87_SIGNATURE_BYTES] = signature
                    .try_into()
                    .map_err(|_| BackendVerifyError::InvalidSignature)?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| BackendVerifyError::InvalidSignature)?;
                if pk.verify(message, &sig_arr, ML_DSA_87_SIGNING_CONTEXT) {
                    Ok(())
                } else {
                    Err(BackendVerifyError::InvalidSignature)
                }
            }
        }
    }
}

/// Explicit fail-closed stub backend used when no cryptographic verifier is
/// available. Never accepts a signature or falls back to checksum-only mode.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableCryptoBackend;

/// Backward-compatible type alias for [`UnavailableCryptoBackend`].
pub type UnavailableSignatureBackend = UnavailableCryptoBackend;

impl SignatureBackend for UnavailableCryptoBackend {
    fn backend_name(&self) -> &'static str {
        "unavailable"
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        _public_key: &[u8],
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), BackendVerifyError> {
        Err(BackendVerifyError::Unavailable(format!(
            "no local {} verifier configured on this host",
            algorithm.as_str()
        )))
    }
}

/// Observed platform `curl` TLS posture, kept strictly factual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransportPosture {
    pub tls_minimum_flag: &'static str,
    pub tls_minimum_version: &'static str,
    pub https_only: bool,
    pub hybrid_pq_kex_verified: bool,
    pub note: &'static str,
}

/// Report the transport posture enforced by `privr update`'s `curl` invocation.
pub const fn update_transport_posture() -> TransportPosture {
    TransportPosture {
        tls_minimum_flag: TLS_MINIMUM.0,
        tls_minimum_version: UPDATE_TLS_MINIMUM,
        https_only: true,
        hybrid_pq_kex_verified: false,
        note: "HTTPS with a TLS minimum prevents downgrade below it; it does not prove negotiated hybrid PQ key exchange.",
    }
}

/// Probe whether an explicit `openssl` CLI on `PATH` reports OpenSSL 3.5+
/// (first OpenSSL LTS line with FIPS 204 ML-DSA support). Never runs during
/// offline privacy commands.
pub fn probe_openssl_pq_support(openssl_program: &str) -> Option<String> {
    let output = Command::new(openssl_program)
        .arg("version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if openssl_version_supports_ml_dsa(trimmed) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Return true when an `openssl version` line identifies OpenSSL 3.5.0 or newer.
pub fn openssl_version_supports_ml_dsa(version_line: &str) -> bool {
    let mut parts = version_line.split_whitespace();
    let Some(name) = parts.next() else {
        return false;
    };
    if name != "OpenSSL" {
        return false;
    }
    let Some(ver) = parts.next() else {
        return false;
    };
    let mut nums = ver.split('.');
    let major = nums.next().and_then(|s| s.parse::<u64>().ok());
    let minor = nums.next().and_then(|s| s.parse::<u64>().ok());
    matches!((major, minor), (Some(m), _) if m > 3)
        || matches!((major, minor), (Some(3), Some(n)) if n >= 5)
}

/// Verification failure reason (every error refuses installation cleanly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    OversizedInput(usize),
    InvalidJson(String),
    InvalidSchema(String),
    RepositoryMismatch(String),
    InvalidVersion(String),
    TagMismatch {
        expected: String,
        actual: String,
    },
    InvalidSourceCommit(String),
    InvalidTarget(String),
    ArchiveNameMismatch {
        expected: String,
        actual: String,
    },
    ArchiveSizeMismatch {
        expected: u64,
        actual: u64,
    },
    InvalidTimestamp(String),
    ExpiredManifest,
    ManifestNotYetValid,
    VersionRollback {
        current: String,
        offered: String,
    },
    BelowMinimumVersion {
        minimum: String,
        offered: String,
    },
    EpochRollback {
        minimum: u64,
        offered: u64,
    },
    MissingRequiredDigest(&'static str),
    InvalidDigestFormat(&'static str),
    DigestMismatch(&'static str),
    ProvenanceFailed(String),
    InvalidTrustRoots(String),
    MissingSignatures,
    DuplicateSignatureKeyId(String),
    UnknownKeyId(String),
    RevokedKeyId(String),
    KeyAlgorithmMismatch {
        key_id: String,
    },
    KeyExpiredOrNotYetValid {
        key_id: String,
    },
    InvalidHex(&'static str),
    InvalidKeyLength {
        algorithm: SignatureAlgorithm,
        actual: usize,
    },
    InvalidSignatureLength {
        algorithm: SignatureAlgorithm,
        actual: usize,
    },
    MissingRequiredAlgorithm(SignatureAlgorithm),
    KeySeparationViolation(String),
    SignatureRejected {
        key_id: String,
        reason: String,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OversizedInput(limit) => write!(f, "manifest exceeds {limit}-byte limit"),
            Self::InvalidJson(msg) => write!(f, "invalid manifest JSON: {msg}"),
            Self::InvalidSchema(schema) => write!(f, "unsupported schema '{schema}'"),
            Self::RepositoryMismatch(repo) => write!(f, "unexpected repository '{repo}'"),
            Self::InvalidVersion(ver) => write!(f, "invalid semantic version '{ver}'"),
            Self::TagMismatch { expected, actual } => {
                write!(f, "tag '{actual}' does not match expected '{expected}'")
            }
            Self::InvalidSourceCommit(commit) => {
                write!(f, "invalid source commit digest '{commit}'")
            }
            Self::InvalidTarget(target) => write!(f, "unsupported release target '{target}'"),
            Self::ArchiveNameMismatch { expected, actual } => {
                write!(
                    f,
                    "archive name '{actual}' does not match expected '{expected}'"
                )
            }
            Self::ArchiveSizeMismatch { expected, actual } => {
                write!(
                    f,
                    "archive size {actual} does not match expected {expected}"
                )
            }
            Self::InvalidTimestamp(field) => write!(f, "invalid RFC 3339 UTC timestamp in {field}"),
            Self::ExpiredManifest => f.write_str("release manifest has expired"),
            Self::ManifestNotYetValid => f.write_str("release manifest issued_at is in the future"),
            Self::VersionRollback { current, offered } => {
                write!(
                    f,
                    "refusing downgrade or replay from installed {current} to {offered}"
                )
            }
            Self::BelowMinimumVersion { minimum, offered } => {
                write!(
                    f,
                    "offered version {offered} is below trust-root minimum {minimum}"
                )
            }
            Self::EpochRollback { minimum, offered } => {
                write!(
                    f,
                    "manifest epoch {offered} is below required minimum epoch {minimum}"
                )
            }
            Self::MissingRequiredDigest(alg) => {
                write!(f, "missing required {alg} digest for selected profile")
            }
            Self::InvalidDigestFormat(alg) => write!(f, "malformed {alg} hex digest"),
            Self::DigestMismatch(alg) => write!(f, "{alg} digest mismatch against archive bytes"),
            Self::ProvenanceFailed(reason) => {
                write!(f, "build provenance verification failed: {reason}")
            }
            Self::InvalidTrustRoots(reason) => write!(f, "invalid trust-root bundle: {reason}"),
            Self::MissingSignatures => f.write_str("release manifest carries no signatures"),
            Self::DuplicateSignatureKeyId(id) => {
                write!(f, "duplicate signature entry for key '{id}'")
            }
            Self::UnknownKeyId(id) => {
                write!(f, "signing key '{id}' is not in the trust-root bundle")
            }
            Self::RevokedKeyId(id) => write!(f, "signing key '{id}' is revoked"),
            Self::KeyAlgorithmMismatch { key_id } => {
                write!(
                    f,
                    "signature algorithm does not match trusted key '{key_id}'"
                )
            }
            Self::KeyExpiredOrNotYetValid { key_id } => {
                write!(f, "trusted key '{key_id}' is outside its validity window")
            }
            Self::InvalidHex(field) => write!(f, "malformed lowercase hex in {field}"),
            Self::InvalidKeyLength { algorithm, actual } => write!(
                f,
                "invalid {} public key length {actual} (expected {})",
                algorithm.as_str(),
                algorithm.public_key_len()
            ),
            Self::InvalidSignatureLength { algorithm, actual } => write!(
                f,
                "invalid {} signature length {actual} (expected {})",
                algorithm.as_str(),
                algorithm.signature_len()
            ),
            Self::MissingRequiredAlgorithm(alg) => {
                write!(
                    f,
                    "missing required {} signature for selected verification profile",
                    alg.as_str()
                )
            }
            Self::KeySeparationViolation(detail) => {
                write!(
                    f,
                    "RFC 10073 section 9.3 key separation violation: {detail}"
                )
            }
            Self::SignatureRejected { key_id, reason } => {
                write!(f, "signature from key '{key_id}' rejected: {reason}")
            }
        }
    }
}

/// Inputs to offline release manifest verification.
pub struct VerificationRequest<'a> {
    pub profile: VerificationProfile,
    pub manifest: &'a ReleaseManifest,
    pub trust_roots: Option<&'a TrustRootBundle>,
    pub expected_target: &'a str,
    pub current_version: &'a str,
    pub last_accepted_epoch: u64,
    pub now_rfc3339: &'a str,
    pub archive_bytes: &'a [u8],
    pub provenance: ProvenanceEvidence,
}

/// Parse a bounded JSON [`ReleaseManifest`], rejecting oversized inputs and
/// unknown fields.
pub fn parse_manifest_json(bytes: &[u8]) -> Result<ReleaseManifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::OversizedInput(MAX_MANIFEST_BYTES));
    }
    serde_json::from_slice(bytes).map_err(|e| ManifestError::InvalidJson(e.to_string()))
}

/// Parse a bounded JSON [`TrustRootBundle`], rejecting oversized inputs and
/// unknown fields.
pub fn parse_trust_roots_json(bytes: &[u8]) -> Result<TrustRootBundle, ManifestError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::OversizedInput(MAX_MANIFEST_BYTES));
    }
    serde_json::from_slice(bytes).map_err(|e| ManifestError::InvalidJson(e.to_string()))
}

/// Build the deterministic, domain-separated canonical byte string covered by
/// every detached signature in [`ReleaseManifest::signatures`].
pub fn canonical_signing_payload(manifest: &ReleaseManifest) -> Vec<u8> {
    let mut out = String::with_capacity(512);
    out.push_str(RELEASE_MANIFEST_SCHEMA);
    out.push('\n');
    out.push_str("repository=");
    out.push_str(&manifest.repository);
    out.push('\n');
    out.push_str("version=");
    out.push_str(&manifest.version);
    out.push('\n');
    out.push_str("tag=");
    out.push_str(&manifest.tag);
    out.push('\n');
    out.push_str("source_commit=");
    out.push_str(&manifest.source_commit);
    out.push('\n');
    out.push_str("target=");
    out.push_str(&manifest.target);
    out.push('\n');
    out.push_str("archive_name=");
    out.push_str(&manifest.archive_name);
    out.push('\n');
    out.push_str("archive_size=");
    out.push_str(&manifest.archive_size.to_string());
    out.push('\n');
    out.push_str("sha256=");
    out.push_str(&manifest.digests.sha256);
    out.push('\n');
    out.push_str("sha384=");
    out.push_str(manifest.digests.sha384.as_deref().unwrap_or(""));
    out.push('\n');
    out.push_str("sha512=");
    out.push_str(manifest.digests.sha512.as_deref().unwrap_or(""));
    out.push('\n');
    out.push_str("issued_at=");
    out.push_str(&manifest.issued_at);
    out.push('\n');
    out.push_str("expires_at=");
    out.push_str(&manifest.expires_at);
    out.push('\n');
    out.push_str("manifest_epoch=");
    out.push_str(&manifest.manifest_epoch.to_string());
    out.push('\n');
    out.into_bytes()
}

/// Verify an archive and release manifest completely offline under the chosen
/// [`VerificationProfile`] using [`NativeCryptoVerifier`] (pure-Rust FIPS 204
/// `ML-DSA-87` and RFC 8032 `Ed25519`).
pub fn verify_release_manifest(
    req: &VerificationRequest<'_>,
) -> Result<VerificationReceipt, ManifestError> {
    verify_release_manifest_with_backend(req, &NativeCryptoVerifier)
}

/// Verify an archive and release manifest completely offline under the chosen
/// [`VerificationProfile`] with an explicit [`SignatureBackend`].
pub fn verify_release_manifest_with_backend(
    req: &VerificationRequest<'_>,
    backend: &dyn SignatureBackend,
) -> Result<VerificationReceipt, ManifestError> {
    if let ProvenanceEvidence::Failed { reason } = &req.provenance {
        return Err(ManifestError::ProvenanceFailed(reason.clone()));
    }

    let manifest = req.manifest;
    if manifest.schema != RELEASE_MANIFEST_SCHEMA {
        return Err(ManifestError::InvalidSchema(manifest.schema.clone()));
    }
    if manifest.repository != REPOSITORY {
        return Err(ManifestError::RepositoryMismatch(
            manifest.repository.clone(),
        ));
    }
    let offered_version = Version::parse(&manifest.version)
        .ok_or_else(|| ManifestError::InvalidVersion(manifest.version.clone()))?;
    let expected_tag = format!("v{offered_version}");
    if manifest.tag != expected_tag {
        return Err(ManifestError::TagMismatch {
            expected: expected_tag,
            actual: manifest.tag.clone(),
        });
    }
    if !is_lower_hex_len(&manifest.source_commit, 40) {
        return Err(ManifestError::InvalidSourceCommit(
            manifest.source_commit.clone(),
        ));
    }
    if !is_supported_target(req.expected_target) || manifest.target != req.expected_target {
        return Err(ManifestError::InvalidTarget(manifest.target.clone()));
    }
    let expected_archive = archive_name(offered_version, req.expected_target);
    if manifest.archive_name != expected_archive {
        return Err(ManifestError::ArchiveNameMismatch {
            expected: expected_archive,
            actual: manifest.archive_name.clone(),
        });
    }
    let actual_size = req.archive_bytes.len() as u64;
    if manifest.archive_size != actual_size {
        return Err(ManifestError::ArchiveSizeMismatch {
            expected: manifest.archive_size,
            actual: actual_size,
        });
    }
    let current_version = Version::parse(req.current_version)
        .ok_or_else(|| ManifestError::InvalidVersion(req.current_version.to_owned()))?;
    if offered_version <= current_version {
        return Err(ManifestError::VersionRollback {
            current: current_version.to_string(),
            offered: offered_version.to_string(),
        });
    }

    let now = parse_utc_order(req.now_rfc3339, "now_rfc3339")?;
    let issued = parse_utc_order(&manifest.issued_at, "issued_at")?;
    let expires = parse_utc_order(&manifest.expires_at, "expires_at")?;
    if expires <= issued {
        return Err(ManifestError::InvalidTimestamp("expires_at".to_owned()));
    }
    if now < issued {
        return Err(ManifestError::ManifestNotYetValid);
    }
    if now > expires {
        return Err(ManifestError::ExpiredManifest);
    }
    if manifest.manifest_epoch < req.last_accepted_epoch {
        return Err(ManifestError::EpochRollback {
            minimum: req.last_accepted_epoch,
            offered: manifest.manifest_epoch,
        });
    }

    let verified_digests = verify_digests(req.profile, &manifest.digests, req.archive_bytes)?;

    if req.profile == VerificationProfile::LegacyChecksumOnly {
        return Ok(VerificationReceipt {
            profile: req.profile,
            repository: manifest.repository.clone(),
            version: manifest.version.clone(),
            tag: manifest.tag.clone(),
            source_commit: manifest.source_commit.clone(),
            target: manifest.target.clone(),
            archive_name: manifest.archive_name.clone(),
            archive_size: manifest.archive_size,
            manifest_epoch: manifest.manifest_epoch,
            verified_digests,
            verified_algorithms: Vec::new(),
            verified_key_ids: Vec::new(),
            verifier_backend: "legacy-checksum-only",
            independent_root_authenticated: false,
            provenance: req.provenance.clone(),
            transport_tls_minimum: UPDATE_TLS_MINIMUM,
            transport_pq_kex_verified: false,
            fips_validation_claimed: false,
        });
    }

    let trust_roots = req.trust_roots.ok_or_else(|| {
        ManifestError::InvalidTrustRoots(
            "independently distributed trust-root bundle is required for this profile".to_owned(),
        )
    })?;
    verify_trust_bundle_bounds(trust_roots, offered_version, manifest.manifest_epoch)?;

    let (verified_algorithms, verified_key_ids) =
        verify_signatures(req.profile, manifest, trust_roots, now, backend)?;

    Ok(VerificationReceipt {
        profile: req.profile,
        repository: manifest.repository.clone(),
        version: manifest.version.clone(),
        tag: manifest.tag.clone(),
        source_commit: manifest.source_commit.clone(),
        target: manifest.target.clone(),
        archive_name: manifest.archive_name.clone(),
        archive_size: manifest.archive_size,
        manifest_epoch: manifest.manifest_epoch,
        verified_digests,
        verified_algorithms,
        verified_key_ids,
        verifier_backend: backend.backend_name(),
        independent_root_authenticated: true,
        provenance: req.provenance.clone(),
        transport_tls_minimum: UPDATE_TLS_MINIMUM,
        transport_pq_kex_verified: false,
        fips_validation_claimed: false,
    })
}

fn verify_trust_bundle_bounds(
    bundle: &TrustRootBundle,
    offered_version: Version,
    manifest_epoch: u64,
) -> Result<(), ManifestError> {
    if bundle.schema != TRUST_ROOTS_SCHEMA {
        return Err(ManifestError::InvalidTrustRoots(format!(
            "unsupported trust-root schema '{}'",
            bundle.schema
        )));
    }
    if bundle.roots.is_empty() {
        return Err(ManifestError::InvalidTrustRoots(
            "trust-root bundle contains no keys".to_owned(),
        ));
    }
    let min_version = Version::parse(&bundle.min_version).ok_or_else(|| {
        ManifestError::InvalidTrustRoots(format!("invalid min_version '{}'", bundle.min_version))
    })?;
    if offered_version < min_version {
        return Err(ManifestError::BelowMinimumVersion {
            minimum: min_version.to_string(),
            offered: offered_version.to_string(),
        });
    }
    if manifest_epoch < bundle.min_manifest_epoch {
        return Err(ManifestError::EpochRollback {
            minimum: bundle.min_manifest_epoch,
            offered: manifest_epoch,
        });
    }
    let mut seen_ids = BTreeSet::new();
    let mut seen_pubkeys: BTreeMap<Vec<u8>, &str> = BTreeMap::new();
    let mut ed25519_prefixes: BTreeMap<[u8; 32], &str> = BTreeMap::new();
    let mut mldsa_prefixes: BTreeMap<[u8; 32], &str> = BTreeMap::new();
    for key in &bundle.roots {
        if key.key_id.trim().is_empty() {
            return Err(ManifestError::InvalidTrustRoots(
                "root key_id must not be empty".to_owned(),
            ));
        }
        if !seen_ids.insert(key.key_id.as_str()) {
            return Err(ManifestError::InvalidTrustRoots(format!(
                "duplicate root key_id '{}'",
                key.key_id
            )));
        }
        let pk_bytes = decode_lower_hex(&key.public_key_hex, "public_key_hex")?;
        if pk_bytes.len() != key.algorithm.public_key_len() {
            return Err(ManifestError::InvalidKeyLength {
                algorithm: key.algorithm,
                actual: pk_bytes.len(),
            });
        }
        let prefix32: [u8; 32] = pk_bytes[..32]
            .try_into()
            .expect("all supported public keys are at least 32 bytes");
        if prefix32.iter().all(|&b| b == 0) {
            return Err(ManifestError::InvalidTrustRoots(format!(
                "root key '{}' has all-zero leading key/rho material",
                key.key_id
            )));
        }
        if let Some(existing_id) = seen_pubkeys.insert(pk_bytes, key.key_id.as_str()) {
            return Err(ManifestError::KeySeparationViolation(format!(
                "duplicate raw public key material shared between root keys '{existing_id}' and '{}'",
                key.key_id
            )));
        }
        match key.algorithm {
            SignatureAlgorithm::Ed25519 => {
                if let Some(pq_id) = mldsa_prefixes.get(&prefix32) {
                    return Err(ManifestError::KeySeparationViolation(format!(
                        "Ed25519 root '{}' and ML-DSA-87 root '{pq_id}' share identical 32-byte key/rho material",
                        key.key_id
                    )));
                }
                ed25519_prefixes.insert(prefix32, key.key_id.as_str());
            }
            SignatureAlgorithm::MlDsa87 => {
                if let Some(ed_id) = ed25519_prefixes.get(&prefix32) {
                    return Err(ManifestError::KeySeparationViolation(format!(
                        "ML-DSA-87 root '{}' and Ed25519 root '{ed_id}' share identical 32-byte key/rho material",
                        key.key_id
                    )));
                }
                mldsa_prefixes.insert(prefix32, key.key_id.as_str());
            }
        }
    }
    Ok(())
}

fn verify_signatures(
    profile: VerificationProfile,
    manifest: &ReleaseManifest,
    trust_roots: &TrustRootBundle,
    now: (u64, u32),
    backend: &dyn SignatureBackend,
) -> Result<(Vec<SignatureAlgorithm>, Vec<String>), ManifestError> {
    if manifest.signatures.is_empty() {
        return Err(ManifestError::MissingSignatures);
    }
    let payload = canonical_signing_payload(manifest);
    let revoked: BTreeSet<&str> = trust_roots
        .revoked_key_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut revoked_pubkeys: BTreeSet<Vec<u8>> = BTreeSet::new();
    for root in &trust_roots.roots {
        if revoked.contains(root.key_id.as_str())
            && let Ok(pk) = decode_lower_hex(&root.public_key_hex, "public_key_hex")
        {
            revoked_pubkeys.insert(pk);
        }
    }
    let mut seen_keys = BTreeSet::new();
    let mut seen_sig_bytes: BTreeMap<Vec<u8>, &str> = BTreeMap::new();
    let mut verified_algs = BTreeSet::new();
    let mut verified_ed25519_ids = BTreeSet::new();
    let mut verified_mldsa87_ids = BTreeSet::new();
    let mut verified_keys = Vec::new();

    for sig in &manifest.signatures {
        if !seen_keys.insert(sig.key_id.as_str()) {
            return Err(ManifestError::DuplicateSignatureKeyId(sig.key_id.clone()));
        }
        if revoked.contains(sig.key_id.as_str()) {
            return Err(ManifestError::RevokedKeyId(sig.key_id.clone()));
        }
        let root = trust_roots
            .roots
            .iter()
            .find(|k| k.key_id == sig.key_id)
            .ok_or_else(|| ManifestError::UnknownKeyId(sig.key_id.clone()))?;
        if root.algorithm != sig.algorithm {
            return Err(ManifestError::KeyAlgorithmMismatch {
                key_id: sig.key_id.clone(),
            });
        }
        let not_before = parse_utc_order(&root.not_before, "root.not_before")?;
        let not_after = parse_utc_order(&root.not_after, "root.not_after")?;
        if not_after <= not_before || now < not_before || now > not_after {
            return Err(ManifestError::KeyExpiredOrNotYetValid {
                key_id: sig.key_id.clone(),
            });
        }
        let pk_bytes = decode_lower_hex(&root.public_key_hex, "public_key_hex")?;
        if revoked_pubkeys.contains(&pk_bytes) {
            return Err(ManifestError::KeySeparationViolation(format!(
                "key '{}' reuses revoked public key material",
                sig.key_id
            )));
        }
        let sig_bytes = decode_lower_hex(&sig.signature_hex, "signature_hex")?;
        if sig_bytes.len() != sig.algorithm.signature_len() {
            return Err(ManifestError::InvalidSignatureLength {
                algorithm: sig.algorithm,
                actual: sig_bytes.len(),
            });
        }
        if let Some(existing_key_id) = seen_sig_bytes.insert(sig_bytes.clone(), sig.key_id.as_str())
        {
            return Err(ManifestError::KeySeparationViolation(format!(
                "duplicate raw signature bytes shared between '{existing_key_id}' and '{}'",
                sig.key_id
            )));
        }
        backend
            .verify(sig.algorithm, &pk_bytes, &payload, &sig_bytes)
            .map_err(|err| ManifestError::SignatureRejected {
                key_id: sig.key_id.clone(),
                reason: err.to_string(),
            })?;
        verified_algs.insert(sig.algorithm);
        match sig.algorithm {
            SignatureAlgorithm::Ed25519 => {
                verified_ed25519_ids.insert(sig.key_id.as_str());
            }
            SignatureAlgorithm::MlDsa87 => {
                verified_mldsa87_ids.insert(sig.key_id.as_str());
            }
        }
        verified_keys.push(sig.key_id.clone());
    }

    match profile {
        VerificationProfile::DualAnchorHybrid => {
            if !verified_algs.contains(&SignatureAlgorithm::Ed25519) {
                return Err(ManifestError::MissingRequiredAlgorithm(
                    SignatureAlgorithm::Ed25519,
                ));
            }
            if !verified_algs.contains(&SignatureAlgorithm::MlDsa87) {
                return Err(ManifestError::MissingRequiredAlgorithm(
                    SignatureAlgorithm::MlDsa87,
                ));
            }
            if !verified_ed25519_ids.is_disjoint(&verified_mldsa87_ids) {
                return Err(ManifestError::KeySeparationViolation(
                    "Ed25519 and ML-DSA-87 verified key sets must be disjoint".to_owned(),
                ));
            }
        }
        VerificationProfile::PostQuantumStrict => {
            if !verified_algs.contains(&SignatureAlgorithm::MlDsa87) {
                return Err(ManifestError::MissingRequiredAlgorithm(
                    SignatureAlgorithm::MlDsa87,
                ));
            }
        }
        VerificationProfile::LegacyChecksumOnly => {}
    }

    Ok((verified_algs.into_iter().collect(), verified_keys))
}

fn verify_digests(
    profile: VerificationProfile,
    digests: &ArtifactDigests,
    archive_bytes: &[u8],
) -> Result<Vec<String>, ManifestError> {
    let mut verified = Vec::with_capacity(3);
    if !is_lower_hex_len(&digests.sha256, 64) {
        return Err(ManifestError::InvalidDigestFormat("sha256"));
    }
    let actual_sha256 = lower_hex(&Sha256::digest(archive_bytes));
    if !ct_eq(actual_sha256.as_bytes(), digests.sha256.as_bytes()) {
        return Err(ManifestError::DigestMismatch("sha256"));
    }
    verified.push("sha256".to_owned());

    let require_cnsa_hashes = matches!(
        profile,
        VerificationProfile::DualAnchorHybrid | VerificationProfile::PostQuantumStrict
    );

    match digests.sha384.as_deref() {
        Some(expected) => {
            if !is_lower_hex_len(expected, 96) {
                return Err(ManifestError::InvalidDigestFormat("sha384"));
            }
            let actual = lower_hex(&Sha384::digest(archive_bytes));
            if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(ManifestError::DigestMismatch("sha384"));
            }
            verified.push("sha384".to_owned());
        }
        None if require_cnsa_hashes => return Err(ManifestError::MissingRequiredDigest("sha384")),
        None => {}
    }

    match digests.sha512.as_deref() {
        Some(expected) => {
            if !is_lower_hex_len(expected, 128) {
                return Err(ManifestError::InvalidDigestFormat("sha512"));
            }
            let actual = lower_hex(&Sha512::digest(archive_bytes));
            if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(ManifestError::DigestMismatch("sha512"));
            }
            verified.push("sha512".to_owned());
        }
        None if require_cnsa_hashes => return Err(ManifestError::MissingRequiredDigest("sha512")),
        None => {}
    }

    Ok(verified)
}

fn parse_utc_order(text: &str, field: &str) -> Result<(u64, u32), ManifestError> {
    if !text.ends_with('Z') {
        return Err(ManifestError::InvalidTimestamp(field.to_owned()));
    }
    try_parse_timestamp_order(text).ok_or_else(|| ManifestError::InvalidTimestamp(field.to_owned()))
}

fn is_supported_target(target: &str) -> bool {
    matches!(
        target,
        "x86_64-pc-windows-msvc"
            | "aarch64-pc-windows-msvc"
            | "x86_64-apple-darwin"
            | "aarch64-apple-darwin"
            | "x86_64-unknown-linux-musl"
            | "aarch64-unknown-linux-musl"
    )
}

fn is_lower_hex_len(text: &str, expected_len: usize) -> bool {
    text.len() == expected_len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_lower_hex(text: &str, field: &'static str) -> Result<Vec<u8>, ManifestError> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return Err(ManifestError::InvalidHex(field));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or(ManifestError::InvalidHex(field))?;
        let lo = hex_nibble(pair[1]).ok_or(ManifestError::InvalidHex(field))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Constant-time byte slice equality for digest comparisons.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::{KeyGen as _, Signer as _};

    const TARGET: &str = "x86_64-unknown-linux-musl";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const NOW: &str = "2026-12-28T12:00:00Z";
    const ARCHIVE_BYTES: &[u8] = b"synthetic privr release archive bytes for #187";

    /// Test-only real cryptographic keypair bundle using genuine RFC 8032
    /// Ed25519 and FIPS 204 ML-DSA-87 keygen and signing over deterministic
    /// test seeds (never production keys).
    struct TestKeyMaterial {
        ed_kp: ed25519_compact::KeyPair,
        pq_pk: [u8; ML_DSA_87_PUBLIC_KEY_BYTES],
        pq_sk: ml_dsa_87::PrivateKey,
        pq_rotated_pk: [u8; ML_DSA_87_PUBLIC_KEY_BYTES],
        pq_rotated_sk: ml_dsa_87::PrivateKey,
        pq_wrong_pk: [u8; ML_DSA_87_PUBLIC_KEY_BYTES],
    }

    impl TestKeyMaterial {
        fn deterministic() -> Self {
            let ed_seed = [0x11u8; 32];
            let ed_kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(ed_seed));
            let (pq_pk_obj, pq_sk) = ml_dsa_87::KG::keygen_from_seed(&[0x22u8; 32]);
            let (pq_rot_pk_obj, pq_rotated_sk) = ml_dsa_87::KG::keygen_from_seed(&[0x33u8; 32]);
            let (pq_wrong_pk_obj, _) = ml_dsa_87::KG::keygen_from_seed(&[0x44u8; 32]);
            Self {
                ed_kp,
                pq_pk: pq_pk_obj.into_bytes(),
                pq_sk,
                pq_rotated_pk: pq_rot_pk_obj.into_bytes(),
                pq_rotated_sk,
                pq_wrong_pk: pq_wrong_pk_obj.into_bytes(),
            }
        }

        fn roots(&self) -> TrustRootBundle {
            TrustRootBundle {
                schema: TRUST_ROOTS_SCHEMA.to_owned(),
                bundle_epoch: 1,
                min_version: "0.16.0".to_owned(),
                min_manifest_epoch: 10,
                roots: vec![
                    TrustRootKey {
                        key_id: "root-ed25519-2026".to_owned(),
                        algorithm: SignatureAlgorithm::Ed25519,
                        public_key_hex: lower_hex(self.ed_kp.pk.as_ref()),
                        not_before: "2026-01-01T00:00:00Z".to_owned(),
                        not_after: "2028-01-01T00:00:00Z".to_owned(),
                    },
                    TrustRootKey {
                        key_id: "root-mldsa87-2026".to_owned(),
                        algorithm: SignatureAlgorithm::MlDsa87,
                        public_key_hex: lower_hex(&self.pq_pk),
                        not_before: "2026-01-01T00:00:00Z".to_owned(),
                        not_after: "2028-01-01T00:00:00Z".to_owned(),
                    },
                    TrustRootKey {
                        key_id: "root-mldsa87-2027".to_owned(),
                        algorithm: SignatureAlgorithm::MlDsa87,
                        public_key_hex: lower_hex(&self.pq_rotated_pk),
                        not_before: "2026-06-01T00:00:00Z".to_owned(),
                        not_after: "2029-01-01T00:00:00Z".to_owned(),
                    },
                ],
                revoked_key_ids: Vec::new(),
            }
        }

        fn sign_ed25519(&self, payload: &[u8]) -> Vec<u8> {
            self.ed_kp.sk.sign(payload, None).as_ref().to_vec()
        }

        fn sign_mldsa87(&self, payload: &[u8]) -> Vec<u8> {
            self.pq_sk
                .try_sign_with_seed(&[0x55u8; 32], payload, ML_DSA_87_SIGNING_CONTEXT)
                .expect("FIPS 204 ML-DSA-87 sign")
                .to_vec()
        }

        fn sign_mldsa87_rotated(&self, payload: &[u8]) -> Vec<u8> {
            self.pq_rotated_sk
                .try_sign_with_seed(&[0x66u8; 32], payload, ML_DSA_87_SIGNING_CONTEXT)
                .expect("FIPS 204 ML-DSA-87 rotated sign")
                .to_vec()
        }
    }

    fn v(text: &str) -> Version {
        Version::parse(text).expect("valid version")
    }

    fn sample_manifest(keys: &TestKeyMaterial, archive: &[u8]) -> ReleaseManifest {
        let mut manifest = ReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
            repository: REPOSITORY.to_owned(),
            version: "0.16.0".to_owned(),
            tag: "v0.16.0".to_owned(),
            source_commit: COMMIT.to_owned(),
            target: TARGET.to_owned(),
            archive_name: archive_name(v("0.16.0"), TARGET),
            archive_size: archive.len() as u64,
            digests: ArtifactDigests {
                sha256: lower_hex(&Sha256::digest(archive)),
                sha384: Some(lower_hex(&Sha384::digest(archive))),
                sha512: Some(lower_hex(&Sha512::digest(archive))),
            },
            issued_at: "2026-12-28T00:00:00Z".to_owned(),
            expires_at: "2027-01-28T00:00:00Z".to_owned(),
            manifest_epoch: 12,
            signatures: Vec::new(),
        };
        let payload = canonical_signing_payload(&manifest);
        let ed_sig = keys.sign_ed25519(&payload);
        let pq_sig = keys.sign_mldsa87(&payload);
        assert_eq!(ed_sig.len(), ED25519_SIGNATURE_BYTES);
        assert_eq!(pq_sig.len(), ML_DSA_87_SIGNATURE_BYTES);
        manifest.signatures.push(ManifestSignature {
            key_id: "root-ed25519-2026".to_owned(),
            algorithm: SignatureAlgorithm::Ed25519,
            signature_hex: lower_hex(&ed_sig),
        });
        manifest.signatures.push(ManifestSignature {
            key_id: "root-mldsa87-2026".to_owned(),
            algorithm: SignatureAlgorithm::MlDsa87,
            signature_hex: lower_hex(&pq_sig),
        });
        manifest
    }

    fn sample_request<'a>(
        profile: VerificationProfile,
        manifest: &'a ReleaseManifest,
        roots: Option<&'a TrustRootBundle>,
    ) -> VerificationRequest<'a> {
        VerificationRequest {
            profile,
            manifest,
            trust_roots: roots,
            expected_target: TARGET,
            current_version: "0.15.0",
            last_accepted_epoch: 10,
            now_rfc3339: NOW,
            archive_bytes: ARCHIVE_BYTES,
            provenance: ProvenanceEvidence::Verified {
                workflow: "github.com/blisspixel/privr/.github/workflows/release.yml".to_owned(),
                source_commit: COMMIT.to_owned(),
            },
        }
    }

    #[test]
    fn valid_legacy_dual_anchor_and_pq_strict_profiles_emit_honest_receipts() {
        let keys = TestKeyMaterial::deterministic();
        let roots = keys.roots();
        let manifest = sample_manifest(&keys, ARCHIVE_BYTES);

        // Legacy mode does not require signatures and explicitly marks independent_root_authenticated = false.
        let mut legacy_manifest = manifest.clone();
        legacy_manifest.signatures.clear();
        legacy_manifest.digests.sha384 = None;
        legacy_manifest.digests.sha512 = None;
        let legacy_receipt = verify_release_manifest(&sample_request(
            VerificationProfile::LegacyChecksumOnly,
            &legacy_manifest,
            None,
        ))
        .expect("legacy checksum mode passes");
        assert!(!legacy_receipt.independent_root_authenticated);
        assert_eq!(legacy_receipt.verifier_backend, "legacy-checksum-only");
        assert_eq!(legacy_receipt.verified_digests, vec!["sha256"]);
        let tls = if cfg!(target_os = "macos") {
            "TLSv1.2"
        } else {
            "TLSv1.3"
        };
        assert_eq!(legacy_receipt.transport_tls_minimum, tls);
        assert!(!legacy_receipt.transport_pq_kex_verified);
        assert!(!legacy_receipt.fips_validation_claimed);

        // Dual-anchor hybrid verifies real RFC 8032 Ed25519 + real FIPS 204 ML-DSA-87 + SHA-256/384/512.
        let hybrid_receipt = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&roots),
        ))
        .expect("dual-anchor hybrid passes with native FIPS 204 ML-DSA-87 + Ed25519");
        assert!(hybrid_receipt.independent_root_authenticated);
        assert_eq!(
            hybrid_receipt.verifier_backend,
            "native-fips204-mldsa87-ed25519"
        );
        assert_eq!(
            hybrid_receipt.verified_digests,
            vec!["sha256", "sha384", "sha512"]
        );
        assert_eq!(
            hybrid_receipt.verified_algorithms,
            vec![SignatureAlgorithm::Ed25519, SignatureAlgorithm::MlDsa87]
        );
        assert!(!hybrid_receipt.fips_validation_claimed);

        // Post-quantum strict passes with real FIPS 204 ML-DSA-87 signature only.
        let mut pq_only = manifest.clone();
        pq_only
            .signatures
            .retain(|s| s.algorithm == SignatureAlgorithm::MlDsa87);
        let pq_receipt = verify_release_manifest(&sample_request(
            VerificationProfile::PostQuantumStrict,
            &pq_only,
            Some(&roots),
        ))
        .expect("pq strict passes with native FIPS 204 ml-dsa-87");
        assert_eq!(
            pq_receipt.verified_algorithms,
            vec![SignatureAlgorithm::MlDsa87]
        );
        assert_eq!(
            pq_receipt.verifier_backend,
            "native-fips204-mldsa87-ed25519"
        );
        assert!(!pq_receipt.fips_validation_claimed);
    }

    #[test]
    fn stripped_pq_signature_and_missing_cnsa_digests_are_rejected() {
        let keys = TestKeyMaterial::deterministic();
        let roots = keys.roots();
        let mut stripped = sample_manifest(&keys, ARCHIVE_BYTES);
        stripped
            .signatures
            .retain(|s| s.algorithm == SignatureAlgorithm::Ed25519);

        let err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &stripped,
            Some(&roots),
        ))
        .expect_err("stripped ML-DSA-87 signature must fail in dual-anchor mode");
        assert_eq!(
            err,
            ManifestError::MissingRequiredAlgorithm(SignatureAlgorithm::MlDsa87)
        );

        let err_strict = verify_release_manifest(&sample_request(
            VerificationProfile::PostQuantumStrict,
            &stripped,
            Some(&roots),
        ))
        .expect_err("Ed25519-only must fail in pq strict mode");
        assert_eq!(
            err_strict,
            ManifestError::MissingRequiredAlgorithm(SignatureAlgorithm::MlDsa87)
        );

        let mut no_sha512 = sample_manifest(&keys, ARCHIVE_BYTES);
        no_sha512.digests.sha512 = None;
        let err_hash = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &no_sha512,
            Some(&roots),
        ))
        .expect_err("SHA-256-only downgrade must fail");
        assert_eq!(err_hash, ManifestError::MissingRequiredDigest("sha512"));
    }

    #[test]
    fn single_bit_signature_tamper_wrong_key_tampered_metadata_and_bad_lengths_fail_closed() {
        let keys = TestKeyMaterial::deterministic();
        let roots = keys.roots();
        let manifest = sample_manifest(&keys, ARCHIVE_BYTES);

        // Single-bit flip in 4,627-byte FIPS 204 ML-DSA-87 signature -> rejected.
        let mut flipped_pq = manifest.clone();
        let pq_sig_entry = flipped_pq
            .signatures
            .iter_mut()
            .find(|s| s.algorithm == SignatureAlgorithm::MlDsa87)
            .expect("pq sig");
        let mut pq_sig_bytes = decode_lower_hex(&pq_sig_entry.signature_hex, "sig").expect("hex");
        let mid = pq_sig_bytes.len() / 2;
        pq_sig_bytes[mid] ^= 0x01;
        pq_sig_entry.signature_hex = lower_hex(&pq_sig_bytes);
        let pq_flip_err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &flipped_pq,
            Some(&roots),
        ))
        .expect_err("single-bit ML-DSA-87 flip must fail");
        assert!(matches!(
            pq_flip_err,
            ManifestError::SignatureRejected { ref key_id, .. } if key_id == "root-mldsa87-2026"
        ));

        // Single-bit flip in 64-byte Ed25519 signature -> rejected.
        let mut flipped_ed = manifest.clone();
        let ed_sig_entry = flipped_ed
            .signatures
            .iter_mut()
            .find(|s| s.algorithm == SignatureAlgorithm::Ed25519)
            .expect("ed sig");
        let mut ed_sig_bytes = decode_lower_hex(&ed_sig_entry.signature_hex, "sig").expect("hex");
        ed_sig_bytes[0] ^= 0x80;
        ed_sig_entry.signature_hex = lower_hex(&ed_sig_bytes);
        let ed_flip_err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &flipped_ed,
            Some(&roots),
        ))
        .expect_err("single-bit Ed25519 flip must fail");
        assert!(matches!(
            ed_flip_err,
            ManifestError::SignatureRejected { ref key_id, .. } if key_id == "root-ed25519-2026"
        ));

        // Wrong FIPS 204 ML-DSA-87 public key in trust roots -> rejected.
        let mut wrong_roots = roots.clone();
        wrong_roots.roots[1].public_key_hex = lower_hex(&keys.pq_wrong_pk);
        let wrong_key_err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&wrong_roots),
        ))
        .expect_err("wrong ML-DSA-87 public key must fail");
        assert!(matches!(
            wrong_key_err,
            ManifestError::SignatureRejected { ref key_id, .. } if key_id == "root-mldsa87-2026"
        ));

        // Tampered archive bytes (same length, 1 bit flipped).
        let mut mutated = ARCHIVE_BYTES.to_vec();
        mutated[0] ^= 0x01;
        let mut req = sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&roots),
        );
        req.archive_bytes = &mutated;
        assert_eq!(
            verify_release_manifest(&req).expect_err("tampered bytes"),
            ManifestError::DigestMismatch("sha256")
        );

        // Tampered manifest metadata invalidates real signatures.
        let mut tampered_commit = manifest.clone();
        tampered_commit.source_commit = "f".repeat(40);
        let err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &tampered_commit,
            Some(&roots),
        ))
        .expect_err("tampered commit must invalidate signatures");
        assert!(matches!(err, ManifestError::SignatureRejected { .. }));

        // Truncated ML-DSA-87 signature (4,626 bytes instead of 4,627).
        let mut short_sig = manifest.clone();
        let pq = short_sig
            .signatures
            .iter_mut()
            .find(|s| s.algorithm == SignatureAlgorithm::MlDsa87)
            .expect("pq sig");
        pq.signature_hex
            .truncate((ML_DSA_87_SIGNATURE_BYTES - 1) * 2);
        assert_eq!(
            verify_release_manifest(&sample_request(
                VerificationProfile::DualAnchorHybrid,
                &short_sig,
                Some(&roots)
            ))
            .expect_err("wrong ML-DSA-87 length"),
            ManifestError::InvalidSignatureLength {
                algorithm: SignatureAlgorithm::MlDsa87,
                actual: ML_DSA_87_SIGNATURE_BYTES - 1,
            }
        );

        // Unknown algorithm suite fails closed at JSON parse time.
        let bad_suite = serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "repository": REPOSITORY,
            "version": "0.16.0",
            "tag": "v0.16.0",
            "source_commit": COMMIT,
            "target": TARGET,
            "archive_name": manifest.archive_name,
            "archive_size": manifest.archive_size,
            "digests": manifest.digests,
            "issued_at": manifest.issued_at,
            "expires_at": manifest.expires_at,
            "manifest_epoch": manifest.manifest_epoch,
            "signatures": [{
                "key_id": "root-unknown",
                "algorithm": "rsa-sha1",
                "signature_hex": "00"
            }]
        });
        assert!(matches!(
            parse_manifest_json(bad_suite.to_string().as_bytes()),
            Err(ManifestError::InvalidJson(_))
        ));
    }

    #[test]
    fn rfc10073_key_separation_rejects_duplicate_keys_shared_rho_and_duplicate_signatures() {
        let keys = TestKeyMaterial::deterministic();
        let manifest = sample_manifest(&keys, ARCHIVE_BYTES);

        // 1. Duplicate raw public key bytes under two distinct key IDs -> rejected.
        let mut dup_pk_roots = keys.roots();
        dup_pk_roots.roots.push(TrustRootKey {
            key_id: "root-mldsa87-alias".to_owned(),
            algorithm: SignatureAlgorithm::MlDsa87,
            public_key_hex: dup_pk_roots.roots[1].public_key_hex.clone(),
            not_before: "2026-01-01T00:00:00Z".to_owned(),
            not_after: "2028-01-01T00:00:00Z".to_owned(),
        });
        let dup_pk_err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&dup_pk_roots),
        ))
        .expect_err("duplicate raw public key must fail RFC 10073 key separation");
        assert!(matches!(
            dup_pk_err,
            ManifestError::KeySeparationViolation(_)
        ));

        // 2. Shared 32-byte leading Ed25519 key / ML-DSA-87 rho material -> rejected in both orders.
        let mut shared_rho_roots = keys.roots();
        let mut shared_pq = keys.pq_pk;
        shared_pq[..32].copy_from_slice(keys.ed_kp.pk.as_ref());
        shared_rho_roots.roots[1].public_key_hex = lower_hex(&shared_pq);
        let shared_err_1 = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&shared_rho_roots),
        ))
        .expect_err("shared 32-byte Ed25519/rho prefix must fail");
        assert!(matches!(
            shared_err_1,
            ManifestError::KeySeparationViolation(_)
        ));
        shared_rho_roots.roots.reverse();
        let shared_err_2 = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&shared_rho_roots),
        ))
        .expect_err("shared 32-byte Ed25519/rho prefix must fail regardless of root order");
        assert!(matches!(
            shared_err_2,
            ManifestError::KeySeparationViolation(_)
        ));

        // 3. Duplicate raw signature bytes across two distinct key IDs -> rejected.
        let roots = keys.roots();
        let mut dup_sig_manifest = manifest.clone();
        let cloned_pq_hex = dup_sig_manifest.signatures[1].signature_hex.clone();
        dup_sig_manifest.signatures.push(ManifestSignature {
            key_id: "root-mldsa87-2027".to_owned(),
            algorithm: SignatureAlgorithm::MlDsa87,
            signature_hex: cloned_pq_hex,
        });
        let dup_sig_err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &dup_sig_manifest,
            Some(&roots),
        ))
        .expect_err("duplicate raw signature bytes must fail");
        assert!(matches!(
            dup_sig_err,
            ManifestError::KeySeparationViolation(_)
        ));

        // 4. All-zero leading key/rho material -> rejected.
        let mut zero_rho_roots = keys.roots();
        let mut zero_pq = keys.pq_pk;
        zero_pq[..32].fill(0);
        zero_rho_roots.roots[1].public_key_hex = lower_hex(&zero_pq);
        let zero_err = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&zero_rho_roots),
        ))
        .expect_err("all-zero rho prefix must fail");
        assert!(matches!(zero_err, ManifestError::InvalidTrustRoots(_)));
    }

    #[test]
    fn rollback_revocation_rotation_expiry_provenance_and_unavailable_backend() {
        let keys = TestKeyMaterial::deterministic();
        let mut roots = keys.roots();
        let manifest = sample_manifest(&keys, ARCHIVE_BYTES);

        // Version downgrade / replay rejected.
        let mut replay_req = sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&roots),
        );
        replay_req.current_version = "0.16.0";
        assert!(matches!(
            verify_release_manifest(&replay_req),
            Err(ManifestError::VersionRollback { .. })
        ));

        // Epoch rollback rejected.
        let mut epoch_req = sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&roots),
        );
        epoch_req.last_accepted_epoch = 13;
        assert!(matches!(
            verify_release_manifest(&epoch_req),
            Err(ManifestError::EpochRollback { .. })
        ));

        // Expired manifest rejected.
        let mut expired_req = sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&roots),
        );
        expired_req.now_rfc3339 = "2027-02-01T00:00:00Z";
        assert_eq!(
            verify_release_manifest(&expired_req),
            Err(ManifestError::ExpiredManifest)
        );

        // Failed GitHub provenance refuses even when signatures are valid.
        let mut bad_prov = sample_request(
            VerificationProfile::DualAnchorHybrid,
            &manifest,
            Some(&roots),
        );
        bad_prov.provenance = ProvenanceEvidence::Failed {
            reason: "attestation signer workflow mismatch".to_owned(),
        };
        assert!(matches!(
            verify_release_manifest(&bad_prov),
            Err(ManifestError::ProvenanceFailed(_))
        ));

        // Explicit UnavailableCryptoBackend stub fails closed (never falls back to checksum-only).
        let unavail = verify_release_manifest_with_backend(
            &sample_request(
                VerificationProfile::DualAnchorHybrid,
                &manifest,
                Some(&roots),
            ),
            &UnavailableCryptoBackend,
        )
        .expect_err("unavailable backend must fail closed");
        assert!(matches!(unavail, ManifestError::SignatureRejected { .. }));

        // Revoking old PQ root rejects old manifest, while rotating to the new active FIPS 204 PQ root succeeds.
        roots.revoked_key_ids.push("root-mldsa87-2026".to_owned());
        assert_eq!(
            verify_release_manifest(&sample_request(
                VerificationProfile::DualAnchorHybrid,
                &manifest,
                Some(&roots)
            )),
            Err(ManifestError::RevokedKeyId("root-mldsa87-2026".to_owned()))
        );

        let mut rotated = manifest.clone();
        rotated
            .signatures
            .retain(|s| s.key_id != "root-mldsa87-2026");
        let payload = canonical_signing_payload(&rotated);
        let new_sig = keys.sign_mldsa87_rotated(&payload);
        rotated.signatures.push(ManifestSignature {
            key_id: "root-mldsa87-2027".to_owned(),
            algorithm: SignatureAlgorithm::MlDsa87,
            signature_hex: lower_hex(&new_sig),
        });
        let rotated_receipt = verify_release_manifest(&sample_request(
            VerificationProfile::DualAnchorHybrid,
            &rotated,
            Some(&roots),
        ))
        .expect("rotated FIPS 204 ML-DSA-87 root succeeds");
        assert!(
            rotated_receipt
                .verified_key_ids
                .contains(&"root-mldsa87-2027".to_owned())
        );
    }

    #[test]
    fn openssl_version_parser_and_transport_posture_are_honest() {
        assert!(!openssl_version_supports_ml_dsa(
            "OpenSSL 3.0.15 3 Sep 2024"
        ));
        assert!(!openssl_version_supports_ml_dsa(
            "OpenSSL 3.4.1 11 Feb 2025"
        ));
        assert!(openssl_version_supports_ml_dsa("OpenSSL 3.5.0 8 Apr 2025"));
        assert!(openssl_version_supports_ml_dsa("OpenSSL 3.5.9 29 Sep 2026"));
        assert!(openssl_version_supports_ml_dsa("OpenSSL 4.0.0 1 Jan 2027"));
        assert!(!openssl_version_supports_ml_dsa("LibreSSL 3.9.2"));

        let posture = update_transport_posture();
        let expected = if cfg!(target_os = "macos") {
            ("--tlsv1.2", "TLSv1.2")
        } else {
            ("--tlsv1.3", "TLSv1.3")
        };
        assert_eq!(
            (posture.tls_minimum_flag, posture.tls_minimum_version),
            expected
        );
        assert!(posture.https_only);
        assert!(!posture.hybrid_pq_kex_verified);
    }
}
