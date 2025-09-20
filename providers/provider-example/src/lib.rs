#![no_std]
#![warn(
    clippy::alloc_instead_of_core,
    clippy::manual_let_else,
    clippy::std_instead_of_core,
    clippy::use_self,
    clippy::upper_case_acronyms,
    elided_lifetimes_in_paths,
    trivial_casts,
    trivial_numeric_casts,
    unreachable_pub,
    unused_import_braces,
    unused_extern_crates,
    unused_qualifications
)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::sync::Arc;

use rustls_lite::crypto::CryptoProvider;
use rustls_lite::pki_types::PrivateKeyDer;

mod aead;
mod hash;
mod hmac;
pub mod hpke;
mod kx;
mod sign;
mod verify;

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: ALL_TLS12_CIPHER_SUITES.to_vec(),
        tls13_cipher_suites: ALL_TLS13_CIPHER_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::ALGORITHMS,
        secure_random: &Provider,
        key_provider: &Provider,
    }
}

#[derive(Debug)]
struct Provider;

impl rustls_lite::crypto::SecureRandom for Provider {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), rustls_lite::crypto::GetRandomFailed> {
        use rand_core::RngCore;
        rand_core::OsRng
            .try_fill_bytes(bytes)
            .map_err(|_| rustls_lite::crypto::GetRandomFailed)
    }
}

impl rustls_lite::crypto::KeyProvider for Provider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls_lite::sign::SigningKey>, rustls_lite::Error> {
        Ok(Arc::new(
            sign::EcdsaSigningKeyP256::try_from(key_der).map_err(|err| {
                #[cfg(feature = "std")]
                let err = rustls_lite::OtherError(Arc::new(err));
                #[cfg(not(feature = "std"))]
                let err = rustls_lite::Error::General(alloc::format!("{}", err));
                err
            })?,
        ))
    }
}

static ALL_TLS12_CIPHER_SUITES: &[&rustls_lite::Tls12CipherSuite] =
    &[TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256];

static ALL_TLS13_CIPHER_SUITES: &[&rustls_lite::Tls13CipherSuite] =
    &[TLS13_CHACHA20_POLY1305_SHA256];

pub static TLS13_CHACHA20_POLY1305_SHA256: &rustls_lite::Tls13CipherSuite =
    &rustls_lite::Tls13CipherSuite {
        common: rustls_lite::crypto::CipherSuiteCommon {
            suite: rustls_lite::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::Sha256,
            confidentiality_limit: u64::MAX,
        },
        protocol_version: rustls_lite::version::TLS13_VERSION,
        hkdf_provider: &rustls_lite::crypto::tls13::HkdfUsingHmac(&hmac::Sha256Hmac),
        aead_alg: &aead::Chacha20Poly1305,
        quic: None,
    };

pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: &rustls_lite::Tls12CipherSuite =
    &rustls_lite::Tls12CipherSuite {
        common: rustls_lite::crypto::CipherSuiteCommon {
            suite: rustls_lite::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::Sha256,
            confidentiality_limit: u64::MAX,
        },
        protocol_version: rustls_lite::version::TLS12_VERSION,
        kx: rustls_lite::crypto::KeyExchangeAlgorithm::ECDHE,
        sign: &[
            rustls_lite::SignatureScheme::RSA_PSS_SHA256,
            rustls_lite::SignatureScheme::RSA_PKCS1_SHA256,
        ],
        prf_provider: &rustls_lite::crypto::tls12::PrfUsingHmac(&hmac::Sha256Hmac),
        aead_alg: &aead::Chacha20Poly1305,
    };
