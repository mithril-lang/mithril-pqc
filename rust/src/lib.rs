//! # mithril-pqc
//!
//! Hybrid post-quantum envelope encryption, wire-compatible across the TypeScript, Python,
//! Rust and Java packages of <https://github.com/mithril-lang/mithril-pqc>.
//!
//! * KEM: X-Wing (ML-KEM-768 + X25519, SHA3-256 combiner)
//! * KDF: HKDF-SHA-256 with mithril-pqc domain-separation labels
//! * AEAD: AES-256-GCM, key and nonce derived per envelope
//!
//! The crate composes RustCrypto primitives (`ml-kem`, `x25519-dalek`, `sha3`, `shake`, `hkdf`,
//! `aes-gcm`); it implements no primitive itself. See `SPEC.md` in the repository.
//!
//! ```
//! let kp = mithril_pqc::KeyPair::generate();
//! let env = mithril_pqc::seal(b"secret", b"context", kp.public_key()).unwrap();
//! let pt = mithril_pqc::open(&env, b"context", kp.secret_key()).unwrap();
//! assert_eq!(pt, b"secret");
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Version of SPEC.md this crate implements.
pub const SPEC_VERSION: &str = "1.0.0";
/// Envelope version byte.
pub const VERSION: u8 = 0x01;
/// Algorithm identifier byte.
pub const ALG_ID: u8 = 0x01;
/// Algorithm name used in the JSON form.
pub const ALG_NAME: &str = "mpqc1-xwing768-hkdfsha256-aes256gcm";
/// Secret key (X-Wing decapsulation seed) length.
pub const SECRET_KEY_LENGTH: usize = 32;
/// Public key length: ML-KEM-768 ek (1184) || X25519 public key (32).
pub const PUBLIC_KEY_LENGTH: usize = 1216;
/// KEM ciphertext length: ML-KEM-768 ct (1088) || X25519 ephemeral public key (32).
pub const KEM_CIPHERTEXT_LENGTH: usize = 1120;
/// Key id length in the envelope header.
pub const KID_LENGTH: usize = 16;
/// Header length: version || alg || kid.
pub const HEADER_LENGTH: usize = 2 + KID_LENGTH;
/// AES-GCM tag length.
pub const TAG_LENGTH: usize = 16;
/// Largest accepted plaintext (1 GiB).
pub const MAX_PLAINTEXT_LENGTH: usize = 1 << 30;
/// Largest accepted associated data (1 GiB).
pub const MAX_AAD_LENGTH: usize = 1 << 30;

const MLKEM_EK: usize = 1184;
const MLKEM_CT: usize = 1088;
const XWING_LABEL: &[u8] = b"\\.//^\\";
const HKDF_SALT: &[u8] = b"mithril-pqc/v1/hkdf-salt";
const HKDF_INFO: &[u8] = b"mithril-pqc/v1/aead-key-nonce";
const FP_LABEL: &[u8] = b"mithril-pqc/v1/fingerprint";

/// Error kinds. `code()` returns the cross-language error code from SPEC.md §9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Malformed envelope or encoding.
    Format,
    /// Unknown version or algorithm.
    Unsupported,
    /// Envelope key id does not match the secret key.
    KeyMismatch,
    /// Authentication failed.
    Decrypt,
    /// Malformed or invalid key.
    InvalidKey,
    /// Input exceeds the size limits.
    Limit,
}

impl Error {
    /// Stable cross-language error code.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Format => "format",
            Error::Unsupported => "unsupported",
            Error::KeyMismatch => "key_mismatch",
            Error::Decrypt => "decrypt",
            Error::InvalidKey => "invalid_key",
            Error::Limit => "limit",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "mithril-pqc: {}", self.code())
    }
}

impl std::error::Error for Error {}

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;

/// A 32-byte X-Wing decapsulation seed. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; SECRET_KEY_LENGTH]);

impl SecretKey {
    /// Wrap 32 secret bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        Ok(SecretKey(arr))
    }
    /// Borrow the raw 32 bytes. Handle with care.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LENGTH] {
        &self.0
    }
    /// Derive the public key.
    pub fn public_key(&self) -> PublicKey {
        Expanded::new(self).public_key()
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// A 1216-byte X-Wing encapsulation key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Parse a public key; only the length is checked here, the full check happens in `seal`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LENGTH {
            return Err(Error::InvalidKey);
        }
        Ok(PublicKey(bytes.to_vec()))
    }
    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// 32-byte fingerprint, SHA-256("mithril-pqc/v1/fingerprint" || pk).
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        Digest::update(&mut h, FP_LABEL);
        Digest::update(&mut h, &self.0);
        h.finalize().into()
    }
    /// Lower-case hex fingerprint.
    pub fn fingerprint_hex(&self) -> String {
        to_hex(&self.fingerprint())
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint_hex())
    }
}

/// A key pair.
#[derive(Clone, Debug)]
pub struct KeyPair {
    secret: SecretKey,
    public: PublicKey,
}

impl KeyPair {
    /// Generate a key pair from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).expect("OS random number generator failed");
        Self::from_seed(&seed[..]).expect("32 bytes")
    }
    /// Deterministic key pair from a 32-byte seed (the secret key itself).
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let secret = SecretKey::from_bytes(seed)?;
        let public = secret.public_key();
        Ok(KeyPair { secret, public })
    }
    /// The secret key.
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret
    }
    /// The public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }
}

/// Generate a key pair from the OS CSPRNG.
pub fn generate_key_pair() -> KeyPair {
    KeyPair::generate()
}

struct Expanded {
    dk_m: DecapsulationKey<MlKem768>,
    sk_x: StaticSecret,
    pk_x: XPublicKey,
}

impl Expanded {
    fn new(sk: &SecretKey) -> Self {
        let mut xof = Shake256::default();
        xof.update(&sk.0);
        let mut reader = xof.finalize_xof();
        let mut expanded = Zeroizing::new([0u8; 96]);
        reader.read(&mut expanded[..]);
        let mut seed = Seed::default();
        seed.copy_from_slice(&expanded[..64]);
        let dk_m = DecapsulationKey::<MlKem768>::from_seed(seed);
        seed.zeroize();
        let mut x = [0u8; 32];
        x.copy_from_slice(&expanded[64..]);
        let sk_x = StaticSecret::from(x);
        x.zeroize();
        let pk_x = XPublicKey::from(&sk_x);
        Expanded { dk_m, sk_x, pk_x }
    }
    fn public_key(&self) -> PublicKey {
        let mut v = Vec::with_capacity(PUBLIC_KEY_LENGTH);
        v.extend_from_slice(&self.dk_m.encapsulation_key().to_bytes());
        v.extend_from_slice(self.pk_x.as_bytes());
        PublicKey(v)
    }
}

fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for part in [ss_m, ss_x, ct_x, pk_x, XWING_LABEL] {
        Digest::update(&mut h, part);
    }
    Zeroizing::new(h.finalize().into())
}

/// Output of the X-Wing KEM layer.
pub struct KemOutput {
    /// 1120-byte X-Wing ciphertext.
    pub kem_ciphertext: Vec<u8>,
    /// 32-byte shared secret, zeroized on drop.
    pub shared_secret: Zeroizing<[u8; 32]>,
}

/// X-Wing EncapsulateDerand. **For test vectors only**: `eseed` must never be reused.
pub fn kem_encapsulate_deterministic(pk: &PublicKey, eseed: &[u8; 64]) -> Result<KemOutput> {
    let pk_m_bytes = &pk.0[..MLKEM_EK];
    let pk_x_bytes: [u8; 32] = pk.0[MLKEM_EK..].try_into().map_err(|_| Error::InvalidKey)?;
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(pk_m_bytes)
        .map_err(|_| Error::InvalidKey)?;
    let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| Error::InvalidKey)?;
    let mut m = ml_kem::B32::default();
    m.copy_from_slice(&eseed[..32]);
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&m);
    m.zeroize();
    let mut ek_x_bytes = [0u8; 32];
    ek_x_bytes.copy_from_slice(&eseed[32..]);
    let ek_x = StaticSecret::from(ek_x_bytes);
    ek_x_bytes.zeroize();
    let ct_x = XPublicKey::from(&ek_x);
    let ss_x = ek_x.diffie_hellman(&XPublicKey::from(pk_x_bytes));
    if !ss_x.was_contributory() {
        return Err(Error::InvalidKey);
    }
    let shared_secret = combiner(&ss_m, ss_x.as_bytes(), ct_x.as_bytes(), &pk_x_bytes);
    let mut kem_ciphertext = Vec::with_capacity(KEM_CIPHERTEXT_LENGTH);
    kem_ciphertext.extend_from_slice(&ct_m);
    kem_ciphertext.extend_from_slice(ct_x.as_bytes());
    Ok(KemOutput {
        kem_ciphertext,
        shared_secret,
    })
}

/// X-Wing Encapsulate with fresh randomness. Most callers want [`seal`].
pub fn kem_encapsulate(pk: &PublicKey) -> Result<KemOutput> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut eseed[..]).expect("OS random number generator failed");
    kem_encapsulate_deterministic(pk, &eseed)
}

fn decapsulate_expanded(kem_ct: &[u8], e: &Expanded) -> Result<Zeroizing<[u8; 32]>> {
    let ct_m =
        ml_kem::Ciphertext::<MlKem768>::try_from(&kem_ct[..MLKEM_CT]).map_err(|_| Error::Format)?;
    let ct_x: [u8; 32] = kem_ct[MLKEM_CT..].try_into().map_err(|_| Error::Format)?;
    let ss_m = e.dk_m.decapsulate(&ct_m);
    let ss_x = e.sk_x.diffie_hellman(&XPublicKey::from(ct_x));
    if !ss_x.was_contributory() {
        return Err(Error::Decrypt);
    }
    Ok(combiner(&ss_m, ss_x.as_bytes(), &ct_x, e.pk_x.as_bytes()))
}

/// X-Wing Decapsulate.
pub fn kem_decapsulate(kem_ciphertext: &[u8], sk: &SecretKey) -> Result<Zeroizing<[u8; 32]>> {
    if kem_ciphertext.len() != KEM_CIPHERTEXT_LENGTH {
        return Err(Error::Format);
    }
    decapsulate_expanded(kem_ciphertext, &Expanded::new(sk))
}

fn header(kid: &[u8]) -> [u8; HEADER_LENGTH] {
    let mut h = [0u8; HEADER_LENGTH];
    h[0] = VERSION;
    h[1] = ALG_ID;
    h[2..].copy_from_slice(kid);
    h
}

fn aead_for(ss: &[u8; 32], header: &[u8]) -> (Aes256Gcm, Zeroizing<[u8; 44]>) {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), ss);
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand_multi_info(&[HKDF_INFO, header], &mut okm[..])
        .expect("44 <= 255*32");
    let cipher = Aes256Gcm::new_from_slice(&okm[..32]).expect("32-byte key");
    (cipher, okm)
}

fn gcm_aad(header: &[u8], kem_ct: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(header.len() + kem_ct.len() + aad.len());
    v.extend_from_slice(header);
    v.extend_from_slice(kem_ct);
    v.extend_from_slice(aad);
    v
}

/// Seal with caller-supplied encapsulation randomness. **For test vectors only.**
pub fn seal_deterministic(
    plaintext: &[u8],
    aad: &[u8],
    pk: &PublicKey,
    eseed: &[u8; 64],
) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_PLAINTEXT_LENGTH || aad.len() > MAX_AAD_LENGTH {
        return Err(Error::Limit);
    }
    let kem = kem_encapsulate_deterministic(pk, eseed)?;
    let h = header(&pk.fingerprint()[..KID_LENGTH]);
    let (cipher, okm) = aead_for(&kem.shared_secret, &h);
    let nonce = Nonce::try_from(&okm[32..44]).expect("12 bytes");
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &gcm_aad(&h, &kem.kem_ciphertext, aad),
            },
        )
        .map_err(|_| Error::Limit)?;
    let mut out = Vec::with_capacity(HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + ct.len());
    out.extend_from_slice(&h);
    out.extend_from_slice(&kem.kem_ciphertext);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Encrypt `plaintext` to `pk`, binding `aad` (which is not stored in the envelope).
pub fn seal(plaintext: &[u8], aad: &[u8], pk: &PublicKey) -> Result<Vec<u8>> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut eseed[..]).expect("OS random number generator failed");
    seal_deterministic(plaintext, aad, pk, &eseed)
}

/// Alias of [`seal`].
pub fn encapsulate(plaintext: &[u8], aad: &[u8], pk: &PublicKey) -> Result<Vec<u8>> {
    seal(plaintext, aad, pk)
}

/// Decrypt an envelope produced by any mithril-pqc implementation.
pub fn open(envelope: &[u8], aad: &[u8], sk: &SecretKey) -> Result<Vec<u8>> {
    if envelope.len() < 2 {
        return Err(Error::Format);
    }
    if envelope[0] != VERSION || envelope[1] != ALG_ID {
        return Err(Error::Unsupported);
    }
    if envelope.len() < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH {
        return Err(Error::Format);
    }
    if envelope.len() > HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + MAX_PLAINTEXT_LENGTH + TAG_LENGTH
        || aad.len() > MAX_AAD_LENGTH
    {
        return Err(Error::Limit);
    }
    let e = Expanded::new(sk);
    let pk = e.public_key();
    let h = &envelope[..HEADER_LENGTH];
    if !bool::from(pk.fingerprint()[..KID_LENGTH].ct_eq(&h[2..])) {
        return Err(Error::KeyMismatch);
    }
    let kem_ct = &envelope[HEADER_LENGTH..HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH];
    let ss = decapsulate_expanded(kem_ct, &e)?;
    let (cipher, okm) = aead_for(&ss, h);
    let nonce = Nonce::try_from(&okm[32..44]).expect("12 bytes");
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &envelope[HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH..],
                aad: &gcm_aad(h, kem_ct, aad),
            },
        )
        .map_err(|_| Error::Decrypt)
}

/// Alias of [`open`].
pub fn decapsulate(envelope: &[u8], aad: &[u8], sk: &SecretKey) -> Result<Vec<u8>> {
    open(envelope, aad, sk)
}

// ------------------------------------------------------------------ encodings and JSON form

/// Lower-case hex.
pub fn to_hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Strict lower-case hex decoding.
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(Error::Format);
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::Format),
    };
    b.chunks(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding.
pub fn base64url_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        let chars = c.len() + 1;
        for i in 0..chars {
            s.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

/// Strict, canonical base64url without padding.
pub fn base64url_decode(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 4 == 1 {
        return Err(Error::Format);
    }
    let val = |c: u8| {
        B64.iter()
            .position(|&x| x == c)
            .map(|p| p as u32)
            .ok_or(Error::Format)
    };
    let mut out = Vec::with_capacity(b.len() * 3 / 4);
    for c in b.chunks(4) {
        let mut n = 0u32;
        for i in 0..4 {
            n = (n << 6) | if i < c.len() { val(c[i])? } else { 0 };
        }
        out.push((n >> 16) as u8);
        if c.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if c.len() > 3 {
            out.push(n as u8);
        }
    }
    if base64url_encode(&out) != s {
        return Err(Error::Format);
    }
    Ok(out)
}

/// JSON form of an envelope (SPEC.md §5.2), as a compact JSON string.
pub fn envelope_to_json(envelope: &[u8]) -> Result<String> {
    if envelope.len() < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH {
        return Err(Error::Format);
    }
    if envelope[0] != VERSION || envelope[1] != ALG_ID {
        return Err(Error::Unsupported);
    }
    Ok(format!(
        "{{\"v\":1,\"alg\":\"{}\",\"kid\":\"{}\",\"enc\":\"{}\",\"ct\":\"{}\"}}",
        ALG_NAME,
        to_hex(&envelope[2..HEADER_LENGTH]),
        base64url_encode(&envelope[HEADER_LENGTH..HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH]),
        base64url_encode(&envelope[HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH..]),
    ))
}

/// Parse the JSON form back into a binary envelope. Strict: exactly `v`, `alg`, `kid`, `enc`, `ct`.
pub fn envelope_from_json(json: &str) -> Result<Vec<u8>> {
    let members = json::parse_flat_object(json).ok_or(Error::Format)?;
    let mut names: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    if names != ["alg", "ct", "enc", "kid", "v"] {
        return Err(Error::Format);
    }
    let get = |k: &str| &members.iter().find(|(n, _)| n == k).expect("present").1;
    if *get("v") != json::Value::Number("1".into()) {
        return Err(Error::Unsupported);
    }
    if *get("alg") != json::Value::String(ALG_NAME.into()) {
        return Err(Error::Unsupported);
    }
    let s = |k: &str| match get(k) {
        json::Value::String(s) => Ok(s.as_str()),
        _ => Err(Error::Format),
    };
    let kid = s("kid")?;
    if kid.len() != 2 * KID_LENGTH {
        return Err(Error::Format);
    }
    let kid = from_hex(kid)?;
    let enc = base64url_decode(s("enc")?)?;
    if enc.len() != KEM_CIPHERTEXT_LENGTH {
        return Err(Error::Format);
    }
    let ct = base64url_decode(s("ct")?)?;
    if ct.len() < TAG_LENGTH {
        return Err(Error::Format);
    }
    let mut out = header(&kid).to_vec();
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// [`seal`] and return the JSON form.
pub fn seal_json(plaintext: &[u8], aad: &[u8], pk: &PublicKey) -> Result<String> {
    envelope_to_json(&seal(plaintext, aad, pk)?)
}

/// [`open`] a JSON envelope.
pub fn open_json(json: &str, aad: &[u8], sk: &SecretKey) -> Result<Vec<u8>> {
    open(&envelope_from_json(json)?, aad, sk)
}

/// Minimal JSON reader for the flat envelope object, so the crate needs no serde dependency.
mod json {
    #[derive(Debug, PartialEq)]
    pub enum Value {
        String(String),
        Number(String),
        Other,
    }

    struct P<'a> {
        b: &'a [u8],
        i: usize,
    }

    impl P<'_> {
        fn ws(&mut self) {
            while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            }
        }
        fn eat(&mut self, c: u8) -> Option<()> {
            self.ws();
            (self.b.get(self.i) == Some(&c)).then(|| self.i += 1)
        }
        fn string(&mut self) -> Option<String> {
            self.eat(b'"')?;
            let mut out = Vec::new();
            loop {
                let c = *self.b.get(self.i)?;
                self.i += 1;
                match c {
                    b'"' => return String::from_utf8(out).ok(),
                    b'\\' => {
                        let e = *self.b.get(self.i)?;
                        self.i += 1;
                        match e {
                            b'"' | b'\\' | b'/' => out.push(e),
                            b'b' => out.push(8),
                            b'f' => out.push(12),
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            b'u' => {
                                let hex =
                                    std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                                let cp = u32::from_str_radix(hex, 16).ok()?;
                                self.i += 4;
                                let ch = char::from_u32(cp)?; // surrogate pairs are never valid here
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                            _ => return None,
                        }
                    }
                    0..=0x1f => return None,
                    _ => out.push(c),
                }
            }
        }
        fn value(&mut self) -> Option<Value> {
            self.ws();
            match *self.b.get(self.i)? {
                b'"' => self.string().map(Value::String),
                b'-' | b'0'..=b'9' => {
                    let st = self.i;
                    while self.i < self.b.len()
                        && matches!(
                            self.b[self.i],
                            b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                        )
                    {
                        self.i += 1;
                    }
                    Some(Value::Number(
                        std::str::from_utf8(&self.b[st..self.i]).ok()?.into(),
                    ))
                }
                b't' | b'f' | b'n' => {
                    for lit in [&b"true"[..], b"false", b"null"] {
                        if self.b[self.i..].starts_with(lit) {
                            self.i += lit.len();
                            return Some(Value::Other);
                        }
                    }
                    None
                }
                b'{' | b'[' => self.skip_nested(),
                _ => None,
            }
        }
        fn skip_nested(&mut self) -> Option<Value> {
            let mut depth = 0i32;
            loop {
                match *self.b.get(self.i)? {
                    b'"' => {
                        self.string()?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            self.i += 1;
                            return Some(Value::Other);
                        }
                    }
                    _ => {}
                }
                self.i += 1;
            }
        }
    }

    pub fn parse_flat_object(s: &str) -> Option<Vec<(String, Value)>> {
        let mut p = P {
            b: s.as_bytes(),
            i: 0,
        };
        p.eat(b'{')?;
        let mut out: Vec<(String, Value)> = Vec::new();
        p.ws();
        if p.eat(b'}').is_none() {
            loop {
                p.ws();
                let k = p.string()?;
                p.eat(b':')?;
                let v = p.value()?;
                if out.iter().any(|(n, _)| *n == k) {
                    return None;
                }
                out.push((k, v));
                if p.eat(b',').is_some() {
                    continue;
                }
                p.eat(b'}')?;
                break;
            }
        }
        p.ws();
        (p.i == p.b.len()).then_some(out)
    }
}
