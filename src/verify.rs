// Signature verification for OpenSSH certificates.
//
// An OpenSSH certificate is signed by a certificate authority (CA). The CA's
// public key is embedded in the certificate as the `signature_key` field and
// the signature itself in the `signature` field. The data that is signed is the
// entire certificate blob up to, but not including, the `signature` field (see
// `Certificate::signed_bytes`).
//
// The `signature` field is itself an SSH wire blob with the following layout.
//
//     string    signature algorithm name
//     string    raw signature
//
// Note that the inner signature algorithm name is not necessarily the same as
// the CA key type: an RSA CA key (`ssh-rsa`) may produce signatures using
// `ssh-rsa` (SHA-1), `rsa-sha2-256` or `rsa-sha2-512`, so the digest to use is
// determined by this inner name rather than by the CA key type.
//
// This module turns the CA `PublicKey`, the parsed signature and the signed
// bytes into a verification result. The actual cryptographic primitives are
// provided by the RustCrypto crates; all of the SSH specific wire framing lives
// here.

use super::error::{Error, ErrorKind, Result};
use super::pubkey::{CurveKind, PublicKey, PublicKeyKind};
use super::reader::Reader;

use signature::Verifier as _;

// Verifies the `signature` of an OpenSSH certificate.
//
// `ca_key` is the certificate authority public key (the certificate's
// `signature_key`), `signature` is the certificate's `signature` field (the SSH
// wire blob described above) and `signed_bytes` is the portion of the
// certificate that was signed.
pub(crate) fn verify(ca_key: &PublicKey, signature: &[u8], signed_bytes: &[u8]) -> Result<()> {
    // The `signature` field is a wire blob of `string(algo)` + `string(sig)`.
    let mut reader = Reader::new(&signature);
    let algo = reader.read_string()?;
    let sig = reader.read_bytes()?;

    match ca_key.kind {
        PublicKeyKind::Rsa(ref key) => verify_rsa(key, &algo, &sig, signed_bytes),
        PublicKeyKind::Ecdsa(ref key) => verify_ecdsa(key, &algo, &sig, signed_bytes),
        PublicKeyKind::Ed25519(ref key) => verify_ed25519(key, &algo, &sig, signed_bytes),
        // DSA (`ssh-dss`) signature verification is implemented for completeness
        // so that `verify_signature` is honest about any certificate it parsed.
        // It has no positive end-to-end test fixture: OpenSSH >= 9.8 removed DSA
        // key generation, so a certificate signed by a DSA CA cannot be produced
        // locally to sign a fixture. See issue #4.
        PublicKeyKind::Dsa(ref key) => verify_dsa(key, &algo, &sig, signed_bytes),
    }
}

// Maps any backend verification error to a `SignatureVerificationFailed`. The
// underlying error is intentionally kept opaque: the only meaningful outcome for
// a caller is "the signature did not verify".
fn verification_failed<E>(_e: E) -> Error {
    Error::with_kind(ErrorKind::SignatureVerificationFailed)
}

fn verify_rsa(
    key: &super::pubkey::RsaPublicKey,
    algo: &str,
    sig: &[u8],
    msg: &[u8],
) -> Result<()> {
    use rsa::traits::SignatureScheme as _;
    use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey};
    use sha2::{Digest, Sha256, Sha512};

    let n = BoxedUint::from_be_slice_vartime(&key.n);
    let e = BoxedUint::from_be_slice_vartime(&key.e);
    let pubkey = PublicKey::new(n, e).map_err(verification_failed)?;

    // The digest and PKCS#1 v1.5 scheme are selected by the inner signature
    // algorithm name, not by the CA key type.
    let (hashed, scheme): (Vec<u8>, Pkcs1v15Sign) = match algo {
        "ssh-rsa" => {
            use sha1::Sha1;
            (Sha1::digest(msg).to_vec(), Pkcs1v15Sign::new::<Sha1>())
        }
        "rsa-sha2-256" => (Sha256::digest(msg).to_vec(), Pkcs1v15Sign::new::<Sha256>()),
        "rsa-sha2-512" => (Sha512::digest(msg).to_vec(), Pkcs1v15Sign::new::<Sha512>()),
        _ => {
            return Err(Error::with_kind(ErrorKind::UnsupportedSignatureAlgorithm(
                algo.to_string(),
            )))
        }
    };

    scheme
        .verify(&pubkey, &hashed, sig)
        .map_err(verification_failed)
}

fn verify_ecdsa(
    key: &super::pubkey::EcdsaPublicKey,
    algo: &str,
    sig: &[u8],
    msg: &[u8],
) -> Result<()> {
    // The ECDSA signature blob is itself a wire structure of two mpints:
    //     mpint    r
    //     mpint    s
    let mut reader = Reader::new(&sig);
    let r = reader.read_mpint()?;
    let s = reader.read_mpint()?;

    match (&key.curve.kind, algo) {
        (CurveKind::Nistp256, "ecdsa-sha2-nistp256") => {
            use p256::ecdsa::{Signature, VerifyingKey};
            let vk = VerifyingKey::from_sec1_bytes(&key.key).map_err(verification_failed)?;
            let sig = Signature::from_slice(&ecdsa_sig_bytes(&r, &s, 32)?)
                .map_err(|_| Error::with_kind(ErrorKind::InvalidSignatureFormat))?;
            vk.verify(msg, &sig).map_err(verification_failed)
        }
        (CurveKind::Nistp384, "ecdsa-sha2-nistp384") => {
            use p384::ecdsa::{Signature, VerifyingKey};
            let vk = VerifyingKey::from_sec1_bytes(&key.key).map_err(verification_failed)?;
            let sig = Signature::from_slice(&ecdsa_sig_bytes(&r, &s, 48)?)
                .map_err(|_| Error::with_kind(ErrorKind::InvalidSignatureFormat))?;
            vk.verify(msg, &sig).map_err(verification_failed)
        }
        (CurveKind::Nistp521, "ecdsa-sha2-nistp521") => {
            use p521::ecdsa::{Signature, VerifyingKey};
            let vk = VerifyingKey::from_sec1_bytes(&key.key).map_err(verification_failed)?;
            let sig = Signature::from_slice(&ecdsa_sig_bytes(&r, &s, 66)?)
                .map_err(|_| Error::with_kind(ErrorKind::InvalidSignatureFormat))?;
            vk.verify(msg, &sig).map_err(verification_failed)
        }
        _ => Err(Error::with_kind(ErrorKind::UnsupportedSignatureAlgorithm(
            algo.to_string(),
        ))),
    }
}

// Builds the fixed-width `r || s` byte representation of an ECDSA signature that
// `ecdsa::Signature::from_slice` expects, where each scalar occupies exactly
// `field_size` bytes. The SSH `mpint` encoding may drop leading zero bytes, so
// each scalar is left-padded to `field_size` first.
fn ecdsa_sig_bytes(r: &[u8], s: &[u8], field_size: usize) -> Result<Vec<u8>> {
    let mut out = left_pad(r, field_size)?;
    out.extend_from_slice(&left_pad(s, field_size)?);

    Ok(out)
}

// Left-pads `value` with zero bytes to `size` bytes. Returns an error if
// `value` is already longer than `size`.
fn left_pad(value: &[u8], size: usize) -> Result<Vec<u8>> {
    if value.len() > size {
        return Err(Error::with_kind(ErrorKind::InvalidSignatureFormat));
    }

    let mut padded = vec![0u8; size - value.len()];
    padded.extend_from_slice(value);

    Ok(padded)
}

fn verify_ed25519(
    key: &super::pubkey::Ed25519PublicKey,
    algo: &str,
    sig: &[u8],
    msg: &[u8],
) -> Result<()> {
    use ed25519_dalek::{Signature, VerifyingKey};

    if algo != "ssh-ed25519" {
        return Err(Error::with_kind(ErrorKind::UnsupportedSignatureAlgorithm(
            algo.to_string(),
        )));
    }

    if key.key.len() != 32 {
        return Err(Error::with_kind(ErrorKind::InvalidSignatureFormat));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&key.key);
    let verifying_key = VerifyingKey::from_bytes(&bytes).map_err(verification_failed)?;

    let sig = Signature::from_slice(sig)
        .map_err(|_| Error::with_kind(ErrorKind::InvalidSignatureFormat))?;

    verifying_key.verify(msg, &sig).map_err(verification_failed)
}

fn verify_dsa(
    key: &super::pubkey::DsaPublicKey,
    algo: &str,
    sig: &[u8],
    msg: &[u8],
) -> Result<()> {
    use dsa::{BoxedUint, Components, Signature, VerifyingKey};
    use sha1::{Digest, Sha1};
    use signature::hazmat::PrehashVerifier as _;

    if algo != "ssh-dss" {
        return Err(Error::with_kind(ErrorKind::UnsupportedSignatureAlgorithm(
            algo.to_string(),
        )));
    }

    let p = BoxedUint::from_be_slice_vartime(&key.p);
    let q = BoxedUint::from_be_slice_vartime(&key.q);
    let g = BoxedUint::from_be_slice_vartime(&key.g);
    let y = BoxedUint::from_be_slice_vartime(&key.y);

    let components =
        Components::from_components(p, q, g).map_err(|_| {
            Error::with_kind(ErrorKind::InvalidSignatureFormat)
        })?;
    let verifying_key =
        VerifyingKey::from_components(components, y).map_err(|_| {
            Error::with_kind(ErrorKind::InvalidSignatureFormat)
        })?;

    // The `ssh-dss` signature blob is a fixed 40-byte value: r (20 bytes)
    // followed by s (20 bytes).
    if sig.len() != 40 {
        return Err(Error::with_kind(ErrorKind::InvalidSignatureFormat));
    }
    let r = BoxedUint::from_be_slice_vartime(&sig[..20]);
    let s = BoxedUint::from_be_slice_vartime(&sig[20..]);
    let signature = Signature::from_components(r, s)
        .ok_or_else(|| Error::with_kind(ErrorKind::InvalidSignatureFormat))?;

    let hashed = Sha1::digest(msg);
    verifying_key
        .verify_prehash(&hashed, &signature)
        .map_err(verification_failed)
}
