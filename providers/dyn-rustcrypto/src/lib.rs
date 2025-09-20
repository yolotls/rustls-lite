#![no_std]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]
#![warn(
    clippy::alloc_instead_of_core,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::checked_conversions,
    clippy::from_iter_instead_of_collect,
    clippy::missing_errors_doc,
    clippy::mod_module_files,
    clippy::implicit_saturating_sub,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    clippy::unwrap_used,
    rust_2018_idioms,
    trivial_numeric_casts,
    unused_lifetimes
)]

#[cfg(not(feature = "alloc"))]
compile_error!("Rustls currently does not support alloc-less environments");

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::sync::Arc;

use pki_types::PrivateKeyDer;
use rustls_lite::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom};
use rustls_lite::sign::SigningKey;

#[derive(Debug)]
pub struct Provider;

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: tls12::suites::TLS12_SUITES.to_vec(),
        tls13_cipher_suites: tls13::suites::TLS13_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::ALGORITHMS,
        secure_random: &Provider,
        key_provider: &Provider,
    }
}

impl SecureRandom for Provider {
    fn fill(&self, #[allow(unused_variables)] bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        feature_eval_expr!(
            [feature = "rand"],
            {
                use rand_core::TryRngCore;
                rand_core::OsRng
                    .try_fill_bytes(bytes)
                    .map_err(|_| GetRandomFailed)
            },
            else Err(GetRandomFailed)
        )
    }
}

impl KeyProvider for Provider {
    fn load_private_key(
        &self,
        #[allow(unused_variables)] key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls_lite::Error> {
        feature_eval_expr!(
            [feature = "sign"],
            sign::any_supported_type(&key_der),
            else Err(rustls_lite::Error::General("not key providers supported".into()))
        )
    }
}

#[cfg(feature = "aead")]
pub mod aead;
#[cfg(feature = "hash")]
pub mod hash;
#[cfg(feature = "hash")]
pub mod hmac;
#[cfg(feature = "kx")]
pub mod kx;
pub mod misc;
#[cfg(feature = "sign")]
pub mod sign;
#[cfg(feature = "tls12")]
pub mod tls12;
pub mod tls13;
#[cfg(feature = "verify")]
pub mod verify;
