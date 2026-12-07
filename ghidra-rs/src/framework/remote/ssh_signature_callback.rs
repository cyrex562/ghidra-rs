//! SSH authentication callback.
//!
//! Port of `ghidra.framework.remote.SSHSignatureCallback`.

use dsa::signature::hazmat::PrehashSigner as _;
use dsa::signature::SignatureEncoding as _;
use sha1::{Digest, Sha1};
use ssh_key::PrivateKey;

/// Errors produced while signing an [`SshSignatureCallback`].
#[derive(Debug)]
pub enum SshSignError {
    /// The supplied private key uses an algorithm other than RSA or DSA.
    UnsupportedKey,
    /// Signature generation failed.
    SignatureFailed(String),
}

impl std::fmt::Display for SshSignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshSignError::UnsupportedKey => write!(f, "Unsupported SSH private key"),
            SshSignError::SignatureFailed(msg) => {
                write!(f, "Cannot generate SSH signature: {msg}")
            }
        }
    }
}

impl std::error::Error for SshSignError {}

/// Callback used to perform SSH authentication.
///
/// Instantiated by the server with a random `token` which must be signed using the user's SSH
/// private key.  It is the responsibility of the callback handler to invoke [`SshSignatureCallback::sign`]
/// and return this object in response to the callback.  The callback must be signed and returned
/// to the server promptly or authentication will fail.
///
/// The supplied token is validated by the server during authentication as one it had issued, but
/// is primarily intended as the basis for the client's signature.
///
/// # Signature format
///
/// The Java original uses BouncyCastle's `RSADigestSigner`/`DSADigestSigner` over a `SHA1Digest`
/// and wraps the raw signature bytes in the SSH wire format:
/// `writeString(alg) || writeBlock(rawSignature)`, where a "block" is a big-endian `u32` length
/// prefix followed by the bytes.  This port reproduces that wire framing exactly.
///
/// * For RSA the raw signature is a PKCS#1 v1.5 signature of the SHA-1 digest of the token, which
///   is bit-for-bit identical to BouncyCastle's `RSADigestSigner(SHA1Digest)` output.
/// * For DSA the raw signature is the ASN.1 DER encoding of the `(r, s)` pair over the SHA-1
///   digest, matching BouncyCastle's `DSADigestSigner(DSASigner, SHA1Digest)` default encoding.
///
/// DSA signatures are randomized, so their exact bytes are not reproducible across runs, but they
/// verify against the corresponding public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSignatureCallback {
    token: Vec<u8>,
    server_signature: Vec<u8>,
    signature: Option<Vec<u8>>,
}

impl SshSignatureCallback {
    /// Construct a callback with a random `token` to be signed by the client.
    ///
    /// `server_signature` is the server's signature of the token (using server PKI).
    pub fn new(token: Vec<u8>, server_signature: Vec<u8>) -> Self {
        Self {
            token,
            server_signature,
            signature: None,
        }
    }

    /// Returns the token to be signed using the user's certificate.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// Returns the signed token bytes set by the callback handler, or `None` if not yet signed.
    pub fn signature(&self) -> Option<&[u8]> {
        self.signature.as_deref()
    }

    /// Returns the server's signature of the token bytes (using server PKI).
    pub fn server_signature(&self) -> &[u8] {
        &self.server_signature
    }

    /// Returns `true` if this callback has been signed.
    pub fn is_signed(&self) -> bool {
        self.signature.is_some()
    }

    /// Sign this challenge with the specified SSH private key.
    ///
    /// Dispatches on the key algorithm (RSA or DSA), signs the SHA-1 digest of the token, and
    /// stores the SSH-wire-formatted signature retrievable via [`Self::signature`].
    ///
    /// Returns [`SshSignError::UnsupportedKey`] for algorithms other than RSA/DSA and
    /// [`SshSignError::SignatureFailed`] if signature generation fails.
    pub fn sign(&mut self, private_key: &PrivateKey) -> Result<(), SshSignError> {
        match private_key.key_data() {
            ssh_key::private::KeypairData::Rsa(rsa_keypair) => {
                let mut priv_key = rsa::PrivateKey::try_from(rsa_keypair)
                    .map_err(|e| SshSignError::SignatureFailed(e.to_string()))?;
                // The key is reconstructed from components without CRT precomputation;
                // signing requires the precomputed CRT values.
                priv_key
                    .precompute()
                    .map_err(|e| SshSignError::SignatureFailed(e.to_string()))?;
                // PKCS#1 v1.5 over a SHA-1 digest of the token; identical to
                // BouncyCastle RSADigestSigner(SHA1Digest).
                let digest = Sha1::digest(&self.token);
                let raw = priv_key
                    .sign(sha1_pkcs1v15_scheme(), &digest)
                    .map_err(|e| SshSignError::SignatureFailed(e.to_string()))?;
                self.signature = Some(build_ssh_signature("ssh-rsa", &raw));
                Ok(())
            }
            ssh_key::private::KeypairData::Dsa(dsa_keypair) => {
                let priv_key = dsa::SigningKey::try_from(dsa_keypair)
                    .map_err(|e| SshSignError::SignatureFailed(e.to_string()))?;
                let digest = Sha1::digest(&self.token);
                let sig: dsa::Signature = priv_key
                    .sign_prehash(&digest)
                    .map_err(|e| SshSignError::SignatureFailed(e.to_string()))?;
                // ASN.1 DER encoding of (r, s); matches BouncyCastle DSADigestSigner default.
                let raw = sig.to_bytes();
                self.signature = Some(build_ssh_signature("ssh-dss", &raw));
                Ok(())
            }
            _ => Err(SshSignError::UnsupportedKey),
        }
    }
}

/// DER `DigestInfo` prefix for SHA-1 (RFC 8017 section 9.2, note 1), followed on the wire by the
/// 20-byte digest inside the PKCS#1 v1.5 `EMSA-PKCS1-v1_5` encoding.
const SHA1_DIGEST_INFO_PREFIX: [u8; 15] = [
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];

/// PKCS#1 v1.5 signature scheme over a SHA-1 digest.
///
/// `rsa` 0.10's `Pkcs1v15Sign::new::<D>()` requires a digest type from the RustCrypto 0.11 digest
/// generation (`digest` 0.11 `AssociatedOid`), while this crate hashes with `sha1` 0.10 (shared
/// with the HMAC-SHA1 users, which are still on `digest` 0.10). The scheme's fields are public, so
/// it is built directly from the standard SHA-1 `DigestInfo` prefix; the output is identical to
/// `Pkcs1v15Sign::new::<Sha1>()` and to BouncyCastle's `RSADigestSigner(SHA1Digest)`.
fn sha1_pkcs1v15_scheme() -> rsa::Pkcs1v15Sign {
    rsa::Pkcs1v15Sign {
        hash_len: Some(20),
        prefix: Box::new(SHA1_DIGEST_INFO_PREFIX),
    }
}

/// Encode `algorithm` and `raw_signature` in the SSH wire format used by the Java original:
/// `writeString(algorithm) || writeBlock(raw_signature)`, each element being a big-endian `u32`
/// length prefix followed by its bytes.
fn build_ssh_signature(algorithm: &str, raw_signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ssh_write_block(algorithm.as_bytes(), &mut out);
    ssh_write_block(raw_signature, &mut out);
    out
}

/// Write a big-endian `u32` length prefix followed by `value`.
fn ssh_write_block(value: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;
    

    const TOKEN: &[u8] = b"the-random-challenge-token";

    // Build a deterministic RSA key at test time from a fixed-seed RNG, so signing is reproducible.
    // Produces a valid RsaPrivateKey and its OpenSSH-wrapped PrivateKey. Test-only.
    fn test_rsa_private_key() -> (rsa::PrivateKey, PrivateKey) {
        use rsa::traits::PublicKeyParts;
        // Deterministic RNG seeded with a fixed value.
        let mut rng = DeterministicRng::new(0x5eed_1234_abcd_0001);
        let bits = 2048;
        let mut rsa_priv = rsa::PrivateKey::new(&mut rng, bits).expect("rsa keygen");
        assert_eq!(rsa_priv.size() * 8, bits);
        // Populate CRT values so the key can be re-encoded into OpenSSH keypair form
        // (which requires the CRT coefficient).
        rsa_priv.precompute().expect("precompute");
        let keypair = ssh_key::private::RsaKeypair::try_from(&rsa_priv).expect("ssh rsa keypair");
        let ssh_priv = PrivateKey::new(
            ssh_key::private::KeypairData::Rsa(keypair),
            "test-rsa-key",
        )
        .expect("ssh private key");
        (rsa_priv, ssh_priv)
    }

    /// Minimal deterministic RNG (SplitMix64) for reproducible key generation in tests.
    struct DeterministicRng {
        state: u64,
    }

    impl DeterministicRng {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }
        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }

    impl rsa::rand_core::TryRng for DeterministicRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok((self.next_u64() >> 32) as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(DeterministicRng::next_u64(self))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            let mut i = 0;
            while i < dest.len() {
                let bytes = self.next_u64().to_le_bytes();
                let take = core::cmp::min(8, dest.len() - i);
                dest[i..i + take].copy_from_slice(&bytes[..take]);
                i += take;
            }
            Ok(())
        }
    }

    impl rsa::rand_core::TryCryptoRng for DeterministicRng {}

    /// Parse the SSH-wire signature back into (algorithm, raw_signature).
    fn parse_ssh_signature(sig: &[u8]) -> (String, Vec<u8>) {
        fn read_block<'a>(buf: &'a [u8]) -> (&'a [u8], &'a [u8]) {
            let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let rest = &buf[4..];
            (&rest[..len], &rest[len..])
        }
        let (alg, rest) = read_block(sig);
        let (raw, tail) = read_block(rest);
        assert!(tail.is_empty(), "trailing bytes in ssh signature");
        (String::from_utf8(alg.to_vec()).unwrap(), raw.to_vec())
    }

    #[test]
    fn test_getters_before_sign() {
        let cb = SshSignatureCallback::new(vec![1, 2, 3], vec![9, 8, 7]);
        assert_eq!(cb.token(), &[1, 2, 3]);
        assert_eq!(cb.server_signature(), &[9, 8, 7]);
        assert!(cb.signature().is_none());
        assert!(!cb.is_signed());
    }

    #[test]
    fn test_sign_sets_signature_and_is_signed() {
        let (_pub, ssh_priv) = test_rsa_private_key();
        let mut cb = SshSignatureCallback::new(TOKEN.to_vec(), vec![0xaa]);
        assert!(!cb.is_signed());
        cb.sign(&ssh_priv).expect("sign");
        assert!(cb.is_signed());
        assert!(cb.signature().is_some());
        // Token and server signature are unchanged by signing.
        assert_eq!(cb.token(), TOKEN);
        assert_eq!(cb.server_signature(), &[0xaa]);
    }

    #[test]
    fn test_signature_wire_format_algorithm() {
        let (_priv, ssh_priv) = test_rsa_private_key();
        let mut cb = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        cb.sign(&ssh_priv).expect("sign");
        let (alg, _raw) = parse_ssh_signature(cb.signature().unwrap());
        assert_eq!(alg, "ssh-rsa");
    }

    #[test]
    fn test_signature_verifies_against_public_key() {
        let (rsa_priv, ssh_priv) = test_rsa_private_key();
        let mut cb = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        cb.sign(&ssh_priv).expect("sign");

        let (_alg, raw) = parse_ssh_signature(cb.signature().unwrap());

        // Verify the raw PKCS#1 v1.5 signature over SHA-1(token) using the public key.
        let pub_key = rsa::PublicKey::from(&rsa_priv);
        let digest = Sha1::digest(TOKEN);
        pub_key
            .verify(sha1_pkcs1v15_scheme(), &digest, &raw)
            .expect("signature should verify against derived public key");
    }

    #[test]
    fn test_sign_is_deterministic_for_rsa() {
        let (_p, ssh_priv) = test_rsa_private_key();
        let mut a = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        let mut b = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        a.sign(&ssh_priv).unwrap();
        b.sign(&ssh_priv).unwrap();
        // RSA PKCS#1 v1.5 is deterministic, so identical tokens yield identical signatures.
        assert_eq!(a.signature(), b.signature());
    }

    #[test]
    fn test_wrong_token_fails_verification() {
        let (rsa_priv, ssh_priv) = test_rsa_private_key();
        let mut cb = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        cb.sign(&ssh_priv).expect("sign");
        let (_alg, raw) = parse_ssh_signature(cb.signature().unwrap());

        let pub_key = rsa::PublicKey::from(&rsa_priv);
        let bad_digest = Sha1::digest(b"a-different-token");
        assert!(pub_key
            .verify(sha1_pkcs1v15_scheme(), &bad_digest, &raw)
            .is_err());
    }

    /// A throwaway 1024-bit DSA key in the traditional OpenSSL format (generated with
    /// `openssl dsaparam 1024` + `gendsa`, used by nothing but this test), read through the
    /// production key reader so the whole DSA path is exercised.
    const TEST_DSA_KEY: &str = "-----BEGIN DSA PRIVATE KEY-----
MIIBuwIBAAKBgQDz63MX5xM60jX4h4lXhBvgGsIrdD0nSyhLouzLpTranazRAVGs
duemecxPxPSwrwUw1NjjdIVk/rl6Aix9ECfl6mwkSHk8LoIUHlnsK7g9i/tHAOy9
IJugJghbxUEDps6kLkOYUy/ZrrI8Igb7exQCkJ7Fmt7cQCPF62rblHr/vwIVAMj0
8B+whmcf9Uo0cq9UaI6DMYoZAoGAEQ1mj+cIoA4d90c3BGoVkimsSpQSdxvfp+zm
GjfFF7NIr6gSc42jkq3hKUXquFMrox/Em3ol7HY2yLyV3AGd6QR6TtEYx1Au/zGj
0yBvAI36IgbgOuhgXnurZ6pbJMjbSIRm9MZDJCJMsP2Tszn32Gbt2a+TcB7mE4Aw
Sj1pfhoCgYEApfBcCAj6aeNlRTOo4mRzfL75PPT0ddNJHrxohJqKbHayDWNuBq8w
uZiCLbUpimbcYYEc8xQoMuL50MTKlS4omQk3FT14fnEcBk7Y1nIImBc2zXn8abpC
Oz3DC1Xfj+klLgXxuDnZ9pYgxxQFUWWxjHGzoEJ6opbmUIImHKf/zsgCFHeZBfv7
Lonb8miKyGUnFmeFD6b1
-----END DSA PRIVATE KEY-----
";

    fn test_dsa_private_key() -> PrivateKey {
        crate::framework::remote::security::ssh_key_manager::get_ssh_private_key_from_reader(
            TEST_DSA_KEY.as_bytes(),
        )
        .expect("parse the DSA test key")
    }

    #[test]
    fn test_dsa_signature_has_ssh_dss_framing_and_verifies_against_the_public_key() {
        use dsa::signature::hazmat::PrehashVerifier as _;

        let ssh_priv = test_dsa_private_key();
        let mut cb = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        cb.sign(&ssh_priv).expect("DSA sign");
        assert!(cb.is_signed());

        let (alg, raw) = parse_ssh_signature(cb.signature().unwrap());
        assert_eq!(alg, "ssh-dss");

        // The raw signature is the DER (r, s) pair over SHA-1(token), as BouncyCastle's
        // DSADigestSigner gives; verify it with the public half of the key.
        let dsa_public = ssh_priv.public_key().key_data().dsa().expect("a DSA public key");
        let verifying_key = dsa::VerifyingKey::try_from(dsa_public).expect("dsa verifying key");
        let signature = dsa::Signature::try_from(raw.as_slice()).expect("DER (r, s)");
        verifying_key
            .verify_prehash(&Sha1::digest(TOKEN), &signature)
            .expect("the DSA signature verifies against the public key");
        assert!(
            verifying_key.verify_prehash(&Sha1::digest(b"a-different-token"), &signature).is_err(),
            "the signature does not verify another token"
        );
    }

    #[test]
    fn test_dsa_signing_twice_gives_two_verifying_signatures() {
        use dsa::signature::hazmat::PrehashVerifier as _;

        let ssh_priv = test_dsa_private_key();
        let verifying_key =
            dsa::VerifyingKey::try_from(ssh_priv.public_key().key_data().dsa().unwrap()).unwrap();
        let mut a = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        let mut b = SshSignatureCallback::new(TOKEN.to_vec(), vec![]);
        a.sign(&ssh_priv).unwrap();
        b.sign(&ssh_priv).unwrap();
        for cb in [&a, &b] {
            let (_, raw) = parse_ssh_signature(cb.signature().unwrap());
            let signature = dsa::Signature::try_from(raw.as_slice()).unwrap();
            verifying_key.verify_prehash(&Sha1::digest(TOKEN), &signature).unwrap();
        }
    }

    #[test]
    fn test_sha1_scheme_matches_der_digest_info_shape() {
        let scheme = sha1_pkcs1v15_scheme();
        assert_eq!(scheme.hash_len, Some(Sha1::digest(b"x").len()));
        // DigestInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING (20 bytes) }: the outer
        // length byte covers everything after itself, i.e. the prefix tail plus the digest.
        assert_eq!(scheme.prefix[0], 0x30);
        assert_eq!(scheme.prefix[1] as usize, scheme.prefix.len() - 2 + 20);
        // Same encoding rule as the scheme `rsa` derives for another digest (SHA-256).
        let sha256 = rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>();
        assert_eq!(sha256.prefix[0], 0x30);
        assert_eq!(sha256.prefix[1] as usize, sha256.prefix.len() - 2 + 32);
        // The final two bytes are OCTET STRING tag and digest length.
        assert_eq!(&scheme.prefix[13..], &[0x04, 0x14]);
    }

    #[test]
    fn test_build_ssh_signature_layout() {
        // "abc" (3 bytes) then raw [0xde,0xad] (2 bytes).
        let out = build_ssh_signature("abc", &[0xde, 0xad]);
        assert_eq!(
            out,
            vec![0, 0, 0, 3, b'a', b'b', b'c', 0, 0, 0, 2, 0xde, 0xad]
        );
    }

    #[test]
    fn test_clone_and_eq() {
        let (_p, ssh_priv) = test_rsa_private_key();
        let mut cb = SshSignatureCallback::new(TOKEN.to_vec(), vec![1]);
        cb.sign(&ssh_priv).unwrap();
        let cb2 = cb.clone();
        assert_eq!(cb, cb2);
        let unsigned = SshSignatureCallback::new(TOKEN.to_vec(), vec![1]);
        assert_ne!(cb, unsigned);
    }
}
