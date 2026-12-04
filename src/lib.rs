#![deny(warnings)]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]

//! The `sshkeys` crate provides types and methods for parsing
//! OpenSSH public keys and certificates.
//!
//! The following public key types are supported.
//!
//! - RSA
//! - DSA
//! - ECDSA
//! - ED25519
//! - ML-DSA-44 + ED25519 (ssh-mldsa44-ed25519)
//!
//! The following OpenSSH certificate types are supported as well.
//!
//! - ssh-rsa-cert-v01@openssh.com
//! - ssh-dss-cert-v01@openssh.com
//! - ecdsa-sha2-nistp256-cert-v01@openssh.com
//! - ecdsa-sha2-nistp384-cert-v01@openssh.com
//! - ecdsa-sha2-nistp512-cert-v01@openssh.com
//! - ssh-ed25519-cert-v01@openssh.com
//! - ssh-mldsa44-ed25519-cert
//!
//! # Examples
//!
//! In order to view examples of this crate in use, please refer to the
//! `examples` directory.

extern crate base64;
extern crate byteorder;
extern crate dsa;
extern crate ed25519_dalek;
extern crate ml_dsa;
extern crate p256;
extern crate p384;
extern crate p521;
extern crate rsa;
extern crate sha1;
extern crate sha2;
extern crate signature;

mod cert;
mod error;
mod keytype;
mod pubkey;
mod reader;
mod verify;
mod writer;

// Serialization and deserialization support for sshkeys
#[cfg(feature = "serde")]
mod serde;

pub use self::cert::{CertType, Certificate};
pub use self::error::{Error, Result};
pub use self::keytype::{KeyType, KeyTypeKind};
pub use self::pubkey::{
    Curve, CurveKind, DsaPublicKey, EcdsaPublicKey, Ed25519PublicKey, Fingerprint, FingerprintKind,
    MlDsa44Ed25519PublicKey, PublicKey, PublicKeyKind, RsaPublicKey,
};
pub use self::reader::Reader;
pub use self::writer::Writer;
