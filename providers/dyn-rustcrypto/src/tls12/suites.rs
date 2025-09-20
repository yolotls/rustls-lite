use crate::feature_slice;
use crate::misc::const_concat_slices;
use rustls_lite::Tls12CipherSuite;

pub const TLS12_SUITES: &[&Tls12CipherSuite] = const_concat_slices!(
    &Tls12CipherSuite,
    feature_slice!([feature = "ecdsa"], ecdsa::TLS_ECDHE_ECDSA_SUITES),
    feature_slice!(
        [any(feature = "rsa-pss", feature = "rsa-pkcs1")],
        rsa::TLS_ECDHE_RSA_SUITES
    )
);

#[cfg(feature = "ecdsa")]
pub mod ecdsa;
#[cfg(any(feature = "rsa-pss", feature = "rsa-pkcs1"))]
pub mod rsa;
pub mod schemes;
