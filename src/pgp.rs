//! OpenPGP for MailForge: key generation and import, encryption, signing,
//! verification, and the PGP/MIME (RFC 3156) framing around them.
//!
//! Built on rPGP (pure Rust). Every function that can fail on user input
//! returns a plain-English error message instead of panicking.
//!
//! Choices:
//! - New keys are v4 keys with an Ed25519 (EdDSA) primary key for signing and
//!   certification, and a Curve25519 ECDH subkey for encryption. This is the
//!   combination every current OpenPGP mail client understands.
//! - Messages are encrypted with SEIPDv1 (integrity-protected) and AES-256,
//!   compressed with ZLIB, and signed inside the encryption when a signer is
//!   given.
//! - Signatures use SHA-256 (hence `micalg=pgp-sha256`).

use std::io::Cursor;

use ::pgp::composed::{
    ArmorOptions, DecryptionOptions, Deserializable, DetachedSignature, Edata, EncryptionCaps, Esk, KeyType, Message,
    MessageBuilder, PublicOrSecret, SecretKeyParamsBuilder, SignedPublicKey, SignedPublicSubKey, SignedSecretKey,
    SubkeyParamsBuilder, TheRing,
};
use ::pgp::crypto::ecc_curve::ECCCurve;
use ::pgp::crypto::hash::HashAlgorithm;
use ::pgp::crypto::public_key::PublicKeyAlgorithm;
use ::pgp::crypto::sym::SymmetricKeyAlgorithm;
use ::pgp::packet::{KeyFlags, Signature, SignatureType};
use ::pgp::types::{
    CompressionAlgorithm, Fingerprint, KeyDetails, KeyId, Password, PublicParams, SigningKey, VerifyingKey,
};
use rsa::traits::PublicKeyParts;

/// A summary of one OpenPGP key (public or secret), suitable for display.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyInfo {
    /// Primary key fingerprint, upper-case hex without spaces.
    pub fingerprint: String,
    /// Primary key ID (last 16 hex digits of a v4 fingerprint), upper-case.
    pub key_id: String,
    /// All user IDs on the key, e.g. `Alice Example <alice@example.test>`.
    pub user_ids: Vec<String>,
    /// E-mail addresses extracted from the user IDs, lower-cased.
    pub emails: Vec<String>,
    /// Creation time of the primary key, Unix seconds.
    pub created: i64,
    /// Expiry time of the primary key, Unix seconds, if it expires.
    pub expires: Option<i64>,
    /// True when the secret key material is present.
    pub is_secret: bool,
    /// Primary key algorithm, e.g. `Ed25519` or `RSA-3072`.
    pub algorithm: String,
    /// True when the key (or one of its subkeys) can encrypt.
    pub can_encrypt: bool,
    /// True when the key (or one of its subkeys) can sign.
    pub can_sign: bool,
}

/// A parsed key with its armored forms.
#[derive(Clone, Debug)]
pub struct ParsedKey {
    /// Display information.
    pub info: KeyInfo,
    /// The ASCII-armored public key (always present, also for secret keys).
    pub armored_public: String,
    /// The ASCII-armored secret key, when the input contained one.
    pub armored_secret: Option<String>,
}

/// The result of checking a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verification {
    /// True only when a known key verified the signature.
    pub valid: bool,
    /// The signer's key ID (16 upper-case hex digits), from the signature or the key.
    pub signer_key_id: Option<String>,
    /// The signer's primary fingerprint, when known.
    pub signer_fingerprint: Option<String>,
    /// The signer's first user ID, when the key was found.
    pub signer_user: Option<String>,
}

/// A decrypted message.
#[derive(Clone, Debug)]
pub struct Decrypted {
    /// The plaintext.
    pub data: Vec<u8>,
    /// The result of checking the inner signature, if the message was signed.
    pub signature: Option<Verification>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn upper_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn key_id_hex(id: &KeyId) -> String {
    upper_hex(id.as_ref())
}

fn fingerprint_hex(k: &impl KeyDetails) -> String {
    upper_hex(k.fingerprint().as_bytes())
}

fn algorithm_name(k: &impl KeyDetails) -> String {
    match (k.algorithm(), k.public_params()) {
        (_, PublicParams::RSA(p)) => format!("RSA-{}", p.key.n().bit_width_vartime()),
        (PublicKeyAlgorithm::EdDSALegacy, _) | (PublicKeyAlgorithm::Ed25519, _) => {
            "Ed25519".into()
        }
        (PublicKeyAlgorithm::Ed448, _) => "Ed448".into(),
        (PublicKeyAlgorithm::X25519, _) => "X25519".into(),
        (PublicKeyAlgorithm::ECDH, _) => "ECDH".into(),
        (PublicKeyAlgorithm::ECDSA, _) => "ECDSA".into(),
        (PublicKeyAlgorithm::DSA, _) => "DSA".into(),
        (PublicKeyAlgorithm::Elgamal, _) => "ElGamal".into(),
        (other, _) => format!("{other:?}"),
    }
}

/// Extracts a lower-cased e-mail address from a user ID such as
/// `Alice <alice@example.test>` or a bare `alice@example.test`.
fn email_from_user_id(uid: &str) -> Option<String> {
    if let (Some(a), Some(b)) = (uid.rfind('<'), uid.rfind('>')) {
        if a < b {
            let e = uid[a + 1..b].trim();
            if e.contains('@') {
                return Some(e.to_lowercase());
            }
        }
    }
    let t = uid.trim();
    if t.contains('@') && !t.contains(' ') {
        return Some(t.to_lowercase());
    }
    None
}

fn flags_empty(f: &KeyFlags) -> bool {
    !(f.certify() || f.sign() || f.encrypt_comms() || f.encrypt_storage())
}

fn flags_encrypt(f: &KeyFlags) -> bool {
    f.encrypt_comms() || f.encrypt_storage()
}

/// Key flags declared for the primary key in its user-ID self-signatures.
fn primary_flags(key: &SignedPublicKey) -> KeyFlags {
    let mut flags = KeyFlags::default();
    for user in &key.details.users {
        for sig in &user.signatures {
            let f = sig.key_flags();
            if !flags_empty(&f) {
                flags = f;
            }
        }
    }
    for sig in &key.details.direct_signatures {
        let f = sig.key_flags();
        if flags_empty(&flags) && !flags_empty(&f) {
            flags = f;
        }
    }
    flags
}

fn subkey_flags(sub: &SignedPublicSubKey) -> KeyFlags {
    sub.signatures
        .iter()
        .map(|s| s.key_flags())
        .find(|f| !flags_empty(f))
        .unwrap_or_default()
}

fn subkey_expired(sub: &SignedPublicSubKey, now: i64) -> bool {
    for sig in &sub.signatures {
        if sig.typ() == Some(SignatureType::SubkeyRevocation) {
            return true;
        }
        if let Some(secs) = sig.key_expiration_time().and_then(|d| d.as_secs()) {
            if created(&sub.key) + i64::from(secs) <= now {
                return true;
            }
        }
    }
    false
}

/// Creation time in Unix seconds.
fn created(k: &impl KeyDetails) -> i64 {
    i64::from(k.created_at().as_secs())
}

/// When the primary key expires, Unix seconds: the latest time any of its
/// user-ID signatures gives.
fn expires_at(key: &SignedPublicKey) -> Option<i64> {
    let secs = key
        .details
        .users
        .iter()
        .flat_map(|u| &u.signatures)
        .filter_map(|s| s.key_expiration_time().and_then(|d| d.as_secs()))
        .max()?;
    Some(created(key) + i64::from(secs))
}

/// Drops signatures other people made on a user ID: they cannot be checked
/// here, and the key is not less valid because of them.
fn own_signatures_only(details: &mut ::pgp::composed::SignedKeyDetails, id: &KeyId, fp: &Fingerprint) {
    let own = |s: &Signature| {
        let (ids, fps) = (s.issuer_key_id(), s.issuer_fingerprint());
        (ids.is_empty() && fps.is_empty()) || ids.contains(&id) || fps.contains(&fp)
    };
    for u in &mut details.users {
        u.signatures.retain(own);
    }
    details.users.retain(|u| !u.signatures.is_empty());
    for a in &mut details.user_attributes {
        a.signatures.retain(own);
    }
    details.user_attributes.retain(|a| !a.signatures.is_empty());
}

fn primary_can_sign(key: &SignedPublicKey) -> bool {
    let f = primary_flags(key);
    if flags_empty(&f) {
        key.algorithm().can_sign()
    } else {
        f.sign() && key.algorithm().can_sign()
    }
}

fn primary_can_encrypt(key: &SignedPublicKey) -> bool {
    let f = primary_flags(key);
    if flags_empty(&f) {
        key.algorithm().can_encrypt()
    } else {
        flags_encrypt(&f) && key.algorithm().can_encrypt()
    }
}

fn subkey_can_sign(sub: &SignedPublicSubKey) -> bool {
    let f = subkey_flags(sub);
    sub.key.algorithm().can_sign() && (flags_empty(&f) || f.sign())
}

fn subkey_can_encrypt(sub: &SignedPublicSubKey) -> bool {
    let f = subkey_flags(sub);
    sub.key.algorithm().can_encrypt() && (flags_empty(&f) || flags_encrypt(&f))
}

fn user_ids(key: &SignedPublicKey) -> Vec<String> {
    key.details
        .users
        .iter()
        .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
        .collect()
}

fn info_for(key: &SignedPublicKey, is_secret: bool) -> KeyInfo {
    let uids = user_ids(key);
    let mut emails: Vec<String> = Vec::new();
    for u in &uids {
        if let Some(e) = email_from_user_id(u) {
            if !emails.contains(&e) {
                emails.push(e);
            }
        }
    }
    KeyInfo {
        fingerprint: fingerprint_hex(key),
        key_id: key_id_hex(&key.legacy_key_id()),
        user_ids: uids,
        emails,
        created: created(key),
        expires: expires_at(key),
        is_secret,
        algorithm: algorithm_name(key),
        can_encrypt: primary_can_encrypt(key) || key.public_subkeys.iter().any(subkey_can_encrypt),
        can_sign: primary_can_sign(key) || key.public_subkeys.iter().any(subkey_can_sign),
    }
}

fn armor_public(key: &SignedPublicKey) -> Result<String, String> {
    key.to_armored_string(ArmorOptions::default())
        .map_err(|e| format!("The public key could not be written out ({e})."))
}

fn armor_secret(key: &SignedSecretKey) -> Result<String, String> {
    key.to_armored_string(ArmorOptions::default())
        .map_err(|e| format!("The secret key could not be written out ({e})."))
}

fn parsed_from(k: PublicOrSecret) -> Result<ParsedKey, String> {
    match k {
        PublicOrSecret::Public(p) => Ok(ParsedKey {
            info: info_for(&p, false),
            armored_public: armor_public(&p)?,
            armored_secret: None,
        }),
        PublicOrSecret::Secret(s) => {
            let armored_secret = armor_secret(&s)?;
            let p = s.to_public_key();
            Ok(ParsedKey {
                info: info_for(&p, true),
                armored_public: armor_public(&p)?,
                armored_secret: Some(armored_secret),
            })
        }
    }
}

/// Splits text into the individual `-----BEGIN PGP ...-----` ... `-----END PGP ...-----` blocks.
fn armor_blocks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN PGP ") {
            cur = Some(String::new());
        }
        if let Some(c) = cur.as_mut() {
            c.push_str(t.trim_end_matches('\r'));
            c.push('\n');
            if t.starts_with("-----END PGP ") {
                if let Some(done) = cur.take() {
                    out.push(done);
                }
            }
        }
    }
    out
}

fn collect_keys(
    iter: Box<dyn Iterator<Item = ::pgp::errors::Result<PublicOrSecret>> + '_>,
    out: &mut Vec<ParsedKey>,
    errors: &mut Vec<String>,
) {
    for item in iter {
        match item {
            Ok(mut k) => {
                match &mut k {
                    PublicOrSecret::Public(p) => {
                        let (id, fp) = (p.legacy_key_id(), p.fingerprint());
                        own_signatures_only(&mut p.details, &id, &fp);
                    }
                    PublicOrSecret::Secret(s) => {
                        let (id, fp) = (s.legacy_key_id(), s.fingerprint());
                        own_signatures_only(&mut s.details, &id, &fp);
                    }
                }
                match k.verify_bindings() {
                    Ok(()) => match parsed_from(k) {
                        Ok(p) => out.push(p),
                        Err(e) => errors.push(e),
                    },
                    Err(e) => errors.push(format!(
                        "A key was skipped because its self-signatures are not valid ({e})."
                    )),
                }
            }
            Err(e) => errors.push(format!("A key could not be read ({e}).")),
        }
    }
}

fn first_secret(armored_secret: &str) -> Result<SignedSecretKey, String> {
    let blocks = armor_blocks(armored_secret);
    let text = blocks.first().map(String::as_str).unwrap_or(armored_secret);
    let (iter, _) = PublicOrSecret::from_armor_many(Cursor::new(text.as_bytes().to_vec()))
        .map_err(|_| "This does not look like an OpenPGP secret key.".to_string())?;
    for item in iter {
        if let Ok(PublicOrSecret::Secret(s)) = item {
            return Ok(s);
        }
    }
    Err("This text does not contain an OpenPGP secret key.".into())
}

fn public_keys_from(text: &str) -> Vec<SignedPublicKey> {
    let mut out = Vec::new();
    for block in armor_blocks(text) {
        if let Ok((iter, _)) = PublicOrSecret::from_armor_many(Cursor::new(block.into_bytes())) {
            for k in iter.flatten() {
                out.push(match k {
                    PublicOrSecret::Public(p) => p,
                    PublicOrSecret::Secret(s) => s.to_public_key(),
                });
            }
        }
    }
    out
}

fn unlock_ok(key: &SignedSecretKey, passphrase: &str) -> bool {
    matches!(key.primary_key.unlock(&Password::from(passphrase), |_, _| Ok(())), Ok(Ok(())))
}

fn wrong_passphrase() -> String {
    "This key is protected by a passphrase and the passphrase was wrong.".into()
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Generates a new key pair for `name <email>`: an Ed25519 primary key for
/// signing and certification plus a Curve25519 ECDH encryption subkey.
/// When `passphrase` is given (and not empty) the secret key is protected with it.
pub fn generate(name: &str, email: &str, passphrase: Option<&str>) -> Result<ParsedKey, String> {
    let email = email.trim();
    if email.is_empty() || !email.contains('@') {
        return Err("Please enter a valid e-mail address for the key.".into());
    }
    let name = name.trim();
    let uid = if name.is_empty() {
        format!("<{email}>")
    } else {
        format!("{name} <{email}>")
    };
    let pass = passphrase.filter(|p| !p.is_empty()).map(str::to_string);

    let subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All)
        .passphrase(pass.clone())
        .build()
        .map_err(|e| format!("The encryption subkey could not be set up ({e})."))?;
    let params = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id(uid)
        .passphrase(pass)
        .preferred_symmetric_algorithms(
            vec![SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128].into(),
        )
        .preferred_hash_algorithms(vec![HashAlgorithm::Sha256, HashAlgorithm::Sha512].into())
        .preferred_compression_algorithms(
            vec![CompressionAlgorithm::ZLIB, CompressionAlgorithm::ZIP].into(),
        )
        .subkey(subkey)
        .build()
        .map_err(|e| format!("The key could not be set up ({e})."))?;

    let signed = params
        .generate(&mut rand::rng())
        .map_err(|e| format!("The key could not be generated ({e})."))?;
    parsed_from(PublicOrSecret::Secret(signed))
}

/// Parses OpenPGP keys from text: one or more armored public or secret key
/// blocks, possibly concatenated with other text in between. Binary
/// (non-armored) key data should go through [`parse_keys_bytes`].
///
/// Keys that cannot be read are skipped; an error is returned only when no key
/// at all could be read.
pub fn parse_keys(text: &str) -> Result<Vec<ParsedKey>, String> {
    let blocks = armor_blocks(text);
    if blocks.is_empty() {
        return Err("No OpenPGP key was found. Keys start with \"-----BEGIN PGP PUBLIC KEY BLOCK-----\".".into());
    }
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for block in blocks {
        match PublicOrSecret::from_armor_many(Cursor::new(block.into_bytes())) {
            Ok((iter, _)) => collect_keys(iter, &mut out, &mut errors),
            Err(_) => errors.push("A block of text is not an OpenPGP key.".into()),
        }
    }
    finish_parse(out, errors)
}

fn finish_parse(out: Vec<ParsedKey>, errors: Vec<String>) -> Result<Vec<ParsedKey>, String> {
    if out.is_empty() {
        Err(errors
            .into_iter()
            .next()
            .unwrap_or_else(|| "No OpenPGP key was found.".into()))
    } else {
        Ok(out)
    }
}

/// Parses OpenPGP keys from bytes: binary key data (as in a `.gpg` or `.pgp`
/// file) or armored text.
pub fn parse_keys_bytes(data: &[u8]) -> Result<Vec<ParsedKey>, String> {
    let first = data.iter().find(|b| !b.is_ascii_whitespace()).copied();
    match first {
        None => Err("The file is empty.".into()),
        Some(b) if b & 0x80 == 0 => parse_keys(&String::from_utf8_lossy(data)),
        Some(_) => {
            let mut out = Vec::new();
            let mut errors = Vec::new();
            match PublicOrSecret::from_bytes_many(Cursor::new(data.to_vec())) {
                Ok(iter) => collect_keys(iter, &mut out, &mut errors),
                Err(e) => errors.push(format!("The keys could not be read ({e}).")),
            }
            finish_parse(out, errors)
        }
    }
}

/// Returns true when `passphrase` unlocks the armored secret key. A key with no
/// passphrase is unlocked by any passphrase, including the empty one.
pub fn check_passphrase(armored_secret: &str, passphrase: &str) -> bool {
    match first_secret(armored_secret) {
        Ok(k) => unlock_ok(&k, passphrase),
        Err(_) => false,
    }
}

/// Returns the first key whose user IDs contain `email` (case-insensitive).
pub fn armored_public_for_email<'a>(keys: &'a [ParsedKey], email: &str) -> Option<&'a ParsedKey> {
    let e = email.trim().to_lowercase();
    keys.iter().find(|k| k.info.emails.contains(&e))
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

fn recipient_name(key: &SignedPublicKey) -> String {
    user_ids(key)
        .into_iter()
        .next()
        .unwrap_or_else(|| key_id_hex(&key.legacy_key_id()))
}

/// One of the key pairs that make up a key.
#[derive(Clone, Copy)]
enum Part<'a> {
    Primary(&'a ::pgp::packet::PublicKey),
    Sub(&'a ::pgp::packet::PublicSubkey),
}

/// The best encryption-capable part of `key`.
fn target_of(key: &SignedPublicKey) -> Result<Part<'_>, String> {
    let now = crate::util::now();
    if expires_at(key).is_some_and(|t| t <= now) {
        return Err(format!("The key for {} has expired.", recipient_name(key)));
    }
    // Prefer the newest valid encryption subkey.
    let sub = key
        .public_subkeys
        .iter()
        .filter(|s| subkey_can_encrypt(s) && !subkey_expired(s, now))
        .max_by_key(|s| created(&s.key));
    if let Some(s) = sub {
        Ok(Part::Sub(&s.key))
    } else if primary_can_encrypt(key) {
        Ok(Part::Primary(&key.primary_key))
    } else {
        Err(format!("The key for {} has no part that can be used for encryption.", recipient_name(key)))
    }
}

/// The part of a secret key that signs, once `passphrase` is known to open it.
fn signing_part<'a>(key: &'a SignedSecretKey, passphrase: &str) -> Result<&'a dyn SigningKey, String> {
    if !unlock_ok(key, passphrase) {
        return Err(wrong_passphrase());
    }
    if primary_can_sign(&key.to_public_key()) {
        return Ok(&key.primary_key);
    }
    key.secret_subkeys
        .iter()
        .find(|s| subkey_can_sign(&s.signed_public_key()))
        .map(|s| &s.key as &dyn SigningKey)
        .ok_or_else(|| "This key cannot be used for signing.".to_string())
}

/// Encrypts `data` to every recipient (armored public keys) with SEIPDv1 and
/// AES-256, using each recipient's encryption subkey. When `signer` is given
/// (armored secret key and its passphrase, `""` if none) the data is signed
/// first and the signature travels inside the encryption.
///
/// To be able to read the message later, include the sender's own public key
/// among the recipients.
pub fn encrypt(
    data: &[u8],
    recipients_armored_public: &[&str],
    signer: Option<(&str, &str)>,
) -> Result<String, String> {
    if recipients_armored_public.is_empty() {
        return Err("There are no recipients to encrypt to.".into());
    }
    let mut keys = Vec::new();
    for armored in recipients_armored_public {
        let found = public_keys_from(armored);
        if found.is_empty() {
            return Err("One of the recipient keys could not be read.".into());
        }
        keys.extend(found);
    }

    let mut rng = rand::rng();
    let mut msg = MessageBuilder::from_bytes("", data.to_vec()).seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    msg.compression(CompressionAlgorithm::ZLIB);
    let signer = match signer {
        Some((armored_secret, pass)) => Some((first_secret(armored_secret)?, pass)),
        None => None,
    };
    if let Some((key, pass)) = &signer {
        msg.sign(signing_part(key, pass)?, Password::from(*pass), HashAlgorithm::Sha256);
    }
    for k in &keys {
        let done = match target_of(k)? {
            Part::Sub(s) => msg.encrypt_to_key(&mut rng, s).map(|_| ()),
            Part::Primary(p) => msg.encrypt_to_key(&mut rng, p).map(|_| ()),
        };
        done.map_err(|e| format!("Encrypting to {} failed ({e}).", recipient_name(k)))?;
    }
    msg.to_armored_string(&mut rng, ArmorOptions::default())
        .map_err(|e| format!("Encryption failed ({e})."))
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// Creates an armored detached binary-mode signature over `data` exactly as
/// given (callers canonicalise MIME entities to CRLF first).
pub fn sign_detached(data: &[u8], armored_secret: &str, passphrase: &str) -> Result<String, String> {
    let key = first_secret(armored_secret)?;
    let part = signing_part(&key, passphrase)?;
    DetachedSignature::sign_binary_data(&mut rand::rng(), &Box::new(part), &Password::from(passphrase), HashAlgorithm::Sha256, data)
        .map_err(|e| format!("Signing failed ({e})."))?
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| format!("The signature could not be written out ({e})."))
}

/// Verifies `sig` with whichever of `keys` (or their subkeys) issued it.
fn verify_with(
    sig: &Signature,
    keys: &[SignedPublicKey],
    check: &dyn Fn(Part) -> bool,
) -> Verification {
    let issuers: Vec<String> = sig.issuer_key_id().iter().map(|k| key_id_hex(k)).collect();
    let issuer_fps: Vec<String> = sig
        .issuer_fingerprint()
        .iter()
        .map(|f| upper_hex(f.as_bytes()))
        .collect();
    let mut result = Verification {
        valid: false,
        signer_key_id: issuers
            .first()
            .cloned()
            .or_else(|| issuer_fps.first().map(|f| f[f.len().saturating_sub(16)..].to_string())),
        signer_fingerprint: None,
        signer_user: None,
    };
    let no_issuer = issuers.is_empty() && issuer_fps.is_empty();
    let matches = |id: &KeyId, fp: String| {
        no_issuer || issuers.contains(&key_id_hex(id)) || issuer_fps.contains(&fp)
    };
    for key in keys {
        let mut candidates: Vec<(Part, String)> = Vec::new();
        if matches(&key.legacy_key_id(), fingerprint_hex(key)) {
            candidates.push((Part::Primary(&key.primary_key), key_id_hex(&key.legacy_key_id())));
        }
        for sub in &key.public_subkeys {
            if matches(&sub.key.legacy_key_id(), fingerprint_hex(&sub.key)) {
                candidates.push((Part::Sub(&sub.key), key_id_hex(&sub.key.legacy_key_id())));
            }
        }
        if candidates.is_empty() {
            continue;
        }
        // Remember who this probably is, even if verification fails.
        if result.signer_fingerprint.is_none() && !no_issuer {
            result.signer_fingerprint = Some(fingerprint_hex(key));
            result.signer_user = user_ids(key).into_iter().next();
        }
        for (k, id) in candidates {
            if check(k) {
                return Verification {
                    valid: true,
                    signer_key_id: Some(id),
                    signer_fingerprint: Some(fingerprint_hex(key)),
                    signer_user: user_ids(key).into_iter().next(),
                };
            }
        }
    }
    result
}

/// Checks an armored detached signature over `data` against the given armored
/// public keys. Never fails: an unreadable signature, an unknown signer or a
/// mismatch all give `valid: false`. The signer's key ID is filled in from the
/// signature whenever it names one.
pub fn verify_detached(data: &[u8], armored_signature: &str, public_keys: &[&str]) -> Verification {
    let invalid = Verification {
        valid: false,
        signer_key_id: None,
        signer_fingerprint: None,
        signer_user: None,
    };
    let blocks = armor_blocks(armored_signature);
    let text = blocks.first().map(String::as_str).unwrap_or(armored_signature);
    let sig = match DetachedSignature::from_string(text) {
        Ok((s, _)) => s.signature,
        Err(_) => return invalid,
    };
    let keys: Vec<SignedPublicKey> = public_keys.iter().flat_map(|k| public_keys_from(k)).collect();
    verify_with(&sig, &keys, &|k| match k {
        Part::Primary(k) => sig.verify(k, data).is_ok(),
        Part::Sub(k) => sig.verify(k, data).is_ok(),
    })
}

// ---------------------------------------------------------------------------
// Decryption
// ---------------------------------------------------------------------------

/// Decrypts an armored PGP MESSAGE with the first of `secret_keys` (armored
/// secret key, passphrase) that it was encrypted to. Compressed and signed
/// inner messages are unpacked; an inner signature is checked against
/// `public_keys_for_verify` and the public parts of `secret_keys`.
pub fn decrypt(
    armored_message: &str,
    secret_keys: &[(&str, &str)],
    public_keys_for_verify: &[&str],
) -> Result<Decrypted, String> {
    let blocks = armor_blocks(armored_message);
    let text = blocks
        .iter()
        .find(|b| b.starts_with("-----BEGIN PGP MESSAGE-----"))
        .map(String::as_str)
        .unwrap_or(armored_message);
    let (msg, _) = Message::from_string(text)
        .map_err(|_| "This is not a readable OpenPGP message.".to_string())?;
    let Message::Encrypted { esk, edata, .. } = &msg else {
        return Err("This OpenPGP message is not encrypted.".into());
    };
    if matches!(edata, Edata::SymEncryptedData { .. }) {
        return Err("This message is encrypted in an outdated way that does not show whether it was changed on the way. It is not safe to open.".into());
    }

    let mut verify_keys: Vec<SignedPublicKey> = public_keys_for_verify
        .iter()
        .flat_map(|k| public_keys_from(k))
        .collect();
    let mut last_err: Option<String> = None;
    let mut parsed_any = false;

    for (armored, pass) in secret_keys {
        let key = match first_secret(armored) {
            Ok(k) => k,
            Err(_) => continue,
        };
        parsed_any = true;
        verify_keys.push(key.to_public_key());
        let addressed = addressed_to(esk, &key);
        if addressed == Addressed::No {
            continue;
        }
        // Reading a message uses it up, so every key gets its own.
        let Ok((again, _)) = Message::from_string(text) else { continue };
        let pw = Password::from(*pass);
        let ring = TheRing {
            secret_keys: vec![&key],
            key_passwords: vec![&pw],
            // What GnuPG 2.3 and newer send to keys made there.
            decrypt_options: DecryptionOptions::new().enable_gnupg_aead(),
            ..Default::default()
        };
        match again.decrypt_the_ring(ring, true) {
            Ok((inner, _)) => {
                let (data, signature) = unpack(inner, &verify_keys)?;
                return Ok(Decrypted { data, signature });
            }
            Err(_) if !unlock_ok(&key, pass) => last_err = Some(wrong_passphrase()),
            // The recipient is hidden, and it is not this key.
            Err(::pgp::errors::Error::MissingKey) if addressed == Addressed::Maybe => {}
            Err(_) => {
                last_err = Some("The message could not be decrypted. It may be damaged or have been tampered with.".into());
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        if parsed_any {
            "This message was not encrypted to any of your keys.".into()
        } else {
            "No usable secret key was given to decrypt this message.".into()
        }
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Addressed {
    Yes,
    /// The message does not say to whom it is encrypted.
    Maybe,
    No,
}

fn addressed_to(esk: &[Esk], key: &SignedSecretKey) -> Addressed {
    let mut out = Addressed::No;
    for e in esk {
        let Esk::PublicKeyEncryptedSessionKey(p) = e else { continue };
        let hit = p.match_identity(key.primary_key.public_key())
            || key.secret_subkeys.iter().any(|s| p.match_identity(s.key.public_key()));
        if hit {
            let hidden = p.id().is_ok_and(|id| id.is_wildcard()) || p.fingerprint().is_ok_and(|f| f.is_none());
            if !hidden {
                return Addressed::Yes;
            }
            out = Addressed::Maybe;
        }
    }
    out
}

/// A decrypted message may unpack to at most this much: a small one can
/// be made to fill the memory.
const MAX_UNPACKED: u64 = 1 << 30;

/// Unwraps compression and signatures down to the literal data.
fn unpack(mut msg: Message, keys: &[SignedPublicKey]) -> Result<(Vec<u8>, Option<Verification>), String> {
    use std::io::Read;
    let damaged = || "The decrypted message is damaged and could not be read.".to_string();
    let mut depth = 0;
    loop {
        let (packed, encrypted) = match &msg {
            Message::Signed { reader, .. } => {
                let inner = reader.get_ref().map_err(|_| damaged())?;
                (inner.is_compressed(), inner.is_encrypted())
            }
            m => (m.is_compressed(), m.is_encrypted()),
        };
        if encrypted {
            return Err("The message is encrypted twice, which is not supported.".into());
        }
        if !packed {
            break;
        }
        depth += 1;
        if depth > 8 {
            return Err(damaged());
        }
        msg = msg.decompress().map_err(|_| damaged())?;
    }
    let mut data = Vec::new();
    (&mut msg).take(MAX_UNPACKED + 1).read_to_end(&mut data).map_err(|_| damaged())?;
    if data.len() as u64 > MAX_UNPACKED {
        return Err("The decrypted message is too large.".into());
    }
    let mut signature = None;
    if let Message::Signed { reader, .. } = &msg {
        // With several signatures, report the innermost one.
        let last = reader.num_signatures().map_err(|_| damaged())?.checked_sub(1).ok_or_else(damaged)?;
        let sig = reader.signature(last).ok().flatten().ok_or_else(damaged)?;
        signature = Some(verify_with(sig, keys, &|k| {
            let k: &dyn VerifyingKey = match k {
                Part::Primary(k) => k,
                Part::Sub(k) => k,
            };
            msg.verify_nested_explicit(last, k).is_ok()
        }));
    }
    Ok((data, signature))
}

// ---------------------------------------------------------------------------
// PGP/MIME (RFC 3156)
// ---------------------------------------------------------------------------

/// Converts bare LF line endings to CRLF (existing CRLF pairs are kept).
pub fn canonicalize_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 32);
    let mut prev = 0u8;
    for &b in data {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

/// Normalises armored text to CRLF line endings with a final CRLF.
fn armored_crlf(armored: &str) -> Vec<u8> {
    let mut v = canonicalize_crlf(armored.trim_end().as_bytes());
    v.extend_from_slice(b"\r\n");
    v
}

/// Builds a `multipart/encrypted` body (RFC 3156 §4) around an armored PGP
/// MESSAGE. Returns the Content-Type header value and the CRLF body.
pub fn pgp_mime_encrypted(armored: &str, boundary: &str) -> (String, Vec<u8>) {
    let ct = format!(
        "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\""
    );
    let mut body = Vec::new();
    body.extend_from_slice(b"This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n");
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Type: application/pgp-encrypted\r\n");
    body.extend_from_slice(b"Content-Description: PGP/MIME version identification\r\n\r\n");
    body.extend_from_slice(b"Version: 1\r\n\r\n");
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n");
    body.extend_from_slice(b"Content-Description: OpenPGP encrypted message\r\n");
    body.extend_from_slice(b"Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n");
    body.extend_from_slice(&armored_crlf(armored));
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (ct, body)
}

/// Builds a `multipart/signed` body (RFC 3156 §5). `signed_entity` must be a
/// complete, CRLF-canonical MIME entity (headers, blank line, body): it is
/// copied byte for byte. Returns the Content-Type header value and the body.
pub fn pgp_mime_signed(signed_entity: &[u8], armored_signature: &str, boundary: &str) -> (String, Vec<u8>) {
    let ct = format!(
        "multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"; boundary=\"{boundary}\""
    );
    let mut body = Vec::new();
    body.extend_from_slice(b"This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n");
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(signed_entity);
    // The CRLF before the delimiter belongs to the delimiter, not the entity.
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n");
    body.extend_from_slice(b"Content-Description: OpenPGP digital signature\r\n");
    body.extend_from_slice(b"Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n");
    body.extend_from_slice(&armored_crlf(armored_signature));
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (ct, body)
}

fn find_armor(text: &[u8], kind: &str) -> Option<String> {
    let begin = format!("-----BEGIN PGP {kind}-----");
    let end = format!("-----END PGP {kind}-----");
    let s = String::from_utf8_lossy(text);
    let a = s.find(&begin)?;
    let b = s[a..].find(&end)? + a + end.len();
    Some(format!("{}\n", s[a..b].replace("\r\n", "\n")))
}

/// Finds an armored PGP MESSAGE in a raw e-mail: the encrypted part of a
/// `multipart/encrypted` message, or an inline `-----BEGIN PGP MESSAGE-----`
/// block in a text body. Transfer encodings are undone first.
pub fn find_encrypted(raw_message: &[u8]) -> Option<String> {
    use mail_parser::MimeHeaders;
    let msg = mail_parser::MessageParser::default().parse(raw_message)?;
    // Prefer the application/octet-stream part of multipart/encrypted.
    for part in &msg.parts {
        if let Some(ct) = part.content_type() {
            if ct.ctype().eq_ignore_ascii_case("application")
                && ct.subtype().is_some_and(|s| s.eq_ignore_ascii_case("octet-stream"))
            {
                if let Some(a) = find_armor(part.contents(), "MESSAGE") {
                    return Some(a);
                }
            }
        }
    }
    msg.parts.iter().find_map(|p| find_armor(p.contents(), "MESSAGE"))
}

/// Byte offset just past the end of the header block (after the blank line).
fn body_start(raw: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < raw.len() {
        let rest = &raw[i..];
        if rest.starts_with(b"\r\n") {
            return Some(i + 2);
        }
        if rest.starts_with(b"\n") {
            return Some(i + 1);
        }
        // Skip to the next line.
        i += rest.iter().position(|&b| b == b'\n')? + 1;
    }
    None
}

/// Positions of boundary delimiter lines in `body`: (start of the "--" at the
/// start of the line, offset just after the line's end, is_closing).
fn delimiters(body: &[u8], boundary: &[u8]) -> Vec<(usize, usize, bool)> {
    let mut out = Vec::new();
    let mut line_start = 0;
    while line_start < body.len() {
        let line_end = body[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| line_start + p + 1)
            .unwrap_or(body.len());
        let line = &body[line_start..line_end];
        if line.len() >= 2 + boundary.len() && line.starts_with(b"--") && &line[2..2 + boundary.len()] == boundary {
            let rest = &line[2 + boundary.len()..];
            let closing = rest.starts_with(b"--");
            let tail = if closing { &rest[2..] } else { rest };
            if tail.iter().all(|b| b.is_ascii_whitespace()) {
                out.push((line_start, line_end, closing));
            }
        }
        line_start = line_end;
    }
    out
}

/// For a `multipart/signed` message, returns the exact bytes of the signed
/// first part (canonicalised to CRLF; the line break before the next delimiter
/// is excluded, per RFC 3156 §5) and the armored signature from the second part.
pub fn find_signed(raw_message: &[u8]) -> Option<(Vec<u8>, String)> {
    use mail_parser::MimeHeaders;
    let headers = mail_parser::MessageParser::default().parse_headers(raw_message)?;
    let ct = headers.content_type()?;
    if !ct.ctype().eq_ignore_ascii_case("multipart")
        || !ct.subtype().is_some_and(|s| s.eq_ignore_ascii_case("signed"))
    {
        return None;
    }
    let boundary = ct.attribute("boundary")?.to_string();
    let start = body_start(raw_message)?;
    let body = &raw_message[start..];
    let delims = delimiters(body, boundary.as_bytes());
    if delims.len() < 3 || delims[0].2 || delims[1].2 {
        return None;
    }
    let strip_eol = |end: usize, from: usize| -> usize {
        let mut e = end;
        if e > from && body[e - 1] == b'\n' {
            e -= 1;
            if e > from && body[e - 1] == b'\r' {
                e -= 1;
            }
        }
        e
    };
    let p1_from = delims[0].1;
    let p1_to = strip_eol(delims[1].0, p1_from);
    let p2_from = delims[1].1;
    let p2_to = strip_eol(delims[2].0, p2_from);
    let entity = canonicalize_crlf(&body[p1_from..p1_to]);

    // The signature part may be transfer-encoded; let mail-parser decode it.
    let part2 = &body[p2_from..p2_to];
    let sig = mail_parser::MessageParser::default()
        .parse(part2)
        .and_then(|m| m.parts.iter().find_map(|p| find_armor(p.contents(), "SIGNATURE")))
        .or_else(|| find_armor(part2, "SIGNATURE"))?;
    Some((entity, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> ParsedKey {
        generate("Alice Example", "Alice@Example.test", None).expect("generate alice")
    }

    fn bob() -> ParsedKey {
        generate("Bob Example", "bob@example.test", None).expect("generate bob")
    }

    #[test]
    fn pgp_generate_parse_round_trip() {
        let a = alice();
        assert_eq!(a.info.emails, vec!["alice@example.test".to_string()]);
        assert_eq!(a.info.user_ids, vec!["Alice Example <Alice@Example.test>".to_string()]);
        assert!(a.info.is_secret && a.info.can_encrypt && a.info.can_sign);
        assert_eq!(a.info.algorithm, "Ed25519");
        assert_eq!(a.info.fingerprint.len(), 40);
        assert_eq!(a.info.key_id.len(), 16);
        assert!(a.info.fingerprint.ends_with(&a.info.key_id));

        let sec = parse_keys(a.armored_secret.as_deref().unwrap()).unwrap();
        assert_eq!(sec.len(), 1);
        assert_eq!(sec[0].info, a.info);
        let public = parse_keys(&a.armored_public).unwrap();
        assert_eq!(public.len(), 1);
        assert_eq!(public[0].info.fingerprint, a.info.fingerprint);
        assert!(!public[0].info.is_secret);
        assert!(public[0].armored_secret.is_none());
        assert!(public[0].info.can_encrypt && public[0].info.can_sign);
        assert!(armored_public_for_email(&public, "ALICE@example.test").is_some());
        assert!(armored_public_for_email(&public, "carol@example.test").is_none());
        assert!(check_passphrase(a.armored_secret.as_deref().unwrap(), ""));
    }

    #[test]
    fn pgp_encrypt_decrypt_and_signatures() {
        let a = alice();
        let b = bob();
        let a_sec = a.armored_secret.clone().unwrap();
        let b_sec = b.armored_secret.clone().unwrap();
        let data = b"Hello Bob,\r\nthis is secret.\r\n";

        // One recipient.
        let ct = encrypt(data, &[&b.armored_public], None).unwrap();
        assert!(ct.starts_with("-----BEGIN PGP MESSAGE-----"));
        let d = decrypt(&ct, &[(&b_sec, "")], &[]).unwrap();
        assert_eq!(d.data, data);
        assert!(d.signature.is_none());
        // Wrong key fails cleanly.
        let e = decrypt(&ct, &[(&a_sec, "")], &[]).unwrap_err();
        assert!(e.contains("not encrypted to any of your keys"), "{e}");

        // Two recipients, each can decrypt.
        let ct2 = encrypt(data, &[&a.armored_public, &b.armored_public], None).unwrap();
        assert_eq!(decrypt(&ct2, &[(&a_sec, "")], &[]).unwrap().data, data);
        assert_eq!(decrypt(&ct2, &[(&b_sec, "")], &[]).unwrap().data, data);
        // Tries each key in turn.
        assert_eq!(decrypt(&ct, &[(&a_sec, ""), (&b_sec, "")], &[]).unwrap().data, data);

        // Sign and encrypt.
        let ct3 = encrypt(data, &[&b.armored_public], Some((&a_sec, ""))).unwrap();
        let d3 = decrypt(&ct3, &[(&b_sec, "")], &[&a.armored_public]).unwrap();
        assert_eq!(d3.data, data);
        let v = d3.signature.unwrap();
        assert!(v.valid);
        assert_eq!(v.signer_fingerprint.as_deref(), Some(a.info.fingerprint.as_str()));
        assert_eq!(v.signer_key_id.as_deref(), Some(a.info.key_id.as_str()));
        assert_eq!(v.signer_user.as_deref(), Some("Alice Example <Alice@Example.test>"));
        // Without Alice's key the signature is reported but not valid.
        let d4 = decrypt(&ct3, &[(&b_sec, "")], &[]).unwrap();
        let v4 = d4.signature.unwrap();
        assert!(!v4.valid);
        assert_eq!(v4.signer_key_id.as_deref(), Some(a.info.key_id.as_str()));

        // Tampered ciphertext.
        let mut bin = Vec::new();
        std::io::Read::read_to_end(&mut ::pgp::armor::Dearmor::new(ct.as_bytes()), &mut bin).unwrap();
        let n = bin.len();
        bin[n - 10] ^= 0x01;
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bin);
        let t = format!("-----BEGIN PGP MESSAGE-----\n\n{b64}\n-----END PGP MESSAGE-----\n");
        let e = decrypt(&t, &[(&b_sec, "")], &[]).unwrap_err();
        assert!(e.contains("damaged or have been tampered"), "{e}");
        // Tampering with the armor text itself.
        let mut lines: Vec<String> = ct.lines().map(str::to_string).collect();
        let mid = lines.len() / 2;
        let l = &mut lines[mid];
        let c = if l.starts_with('A') { "B" } else { "A" };
        l.replace_range(0..1, c);
        assert!(decrypt(&lines.join("\n"), &[(&b_sec, "")], &[]).is_err());

        // Detached signatures.
        let sig = sign_detached(data, &a_sec, "").unwrap();
        assert!(sig.starts_with("-----BEGIN PGP SIGNATURE-----"));
        let v = verify_detached(data, &sig, &[&a.armored_public]);
        assert!(v.valid);
        assert_eq!(v.signer_fingerprint.as_deref(), Some(a.info.fingerprint.as_str()));
        let mut changed = data.to_vec();
        changed[0] ^= 0x20;
        assert!(!verify_detached(&changed, &sig, &[&a.armored_public]).valid);
        let v = verify_detached(data, &sig, &[&b.armored_public]);
        assert!(!v.valid);
        assert_eq!(v.signer_key_id.as_deref(), Some(a.info.key_id.as_str()));
        assert!(!verify_detached(data, "garbage", &[&a.armored_public]).valid);

        // PGP/MIME signed round trip through a full message.
        let entity = canonicalize_crlf(
            b"Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 7bit\n\nHi Bob,\nsigned text.\n",
        );
        let esig = sign_detached(&entity, &a_sec, "").unwrap();
        let (ctype, body) = pgp_mime_signed(&entity, &esig, "b1_signed_xyz");
        assert!(ctype.contains("micalg=pgp-sha256"));
        assert!(ctype.contains("protocol=\"application/pgp-signature\""));
        let mut raw = format!(
            "From: Alice Example <alice@example.test>\r\nTo: bob@example.test\r\nSubject: Test\r\nMIME-Version: 1.0\r\nContent-Type: {ctype}\r\n\r\n"
        )
        .into_bytes();
        raw.extend_from_slice(&body);
        let (got, gsig) = find_signed(&raw).unwrap();
        assert_eq!(got, entity);
        assert!(verify_detached(&got, &gsig, &[&a.armored_public]).valid);
        // Also when the stored message uses bare LF line endings.
        let lf: Vec<u8> = String::from_utf8(raw.clone()).unwrap().replace("\r\n", "\n").into_bytes();
        let (got2, gsig2) = find_signed(&lf).unwrap();
        assert_eq!(got2, entity);
        assert!(verify_detached(&got2, &gsig2, &[&a.armored_public]).valid);
        assert!(find_signed(b"Subject: x\r\nContent-Type: text/plain\r\n\r\nhello\r\n").is_none());

        // PGP/MIME encrypted round trip.
        let (ctype, body) = pgp_mime_encrypted(&ct, "b2_enc_xyz");
        assert!(ctype.starts_with("multipart/encrypted"));
        assert!(ctype.contains("protocol=\"application/pgp-encrypted\""));
        let mut raw = format!("Subject: Secret\r\nMIME-Version: 1.0\r\nContent-Type: {ctype}\r\n\r\n").into_bytes();
        raw.extend_from_slice(&body);
        assert!(String::from_utf8_lossy(&body).contains("Version: 1"));
        let found = find_encrypted(&raw).unwrap();
        assert_eq!(found.trim(), ct.replace("\r\n", "\n").trim());
        assert_eq!(decrypt(&found, &[(&b_sec, "")], &[]).unwrap().data, data);
        // Inline PGP.
        let inline = format!("Subject: Inline\r\nContent-Type: text/plain\r\n\r\nSee below.\r\n\r\n{ct}\r\nBye\r\n");
        let found = find_encrypted(inline.as_bytes()).unwrap();
        assert_eq!(decrypt(&found, &[(&b_sec, "")], &[]).unwrap().data, data);
        assert!(find_encrypted(b"Subject: plain\r\n\r\nnothing here\r\n").is_none());

        // Two concatenated public keys.
        let both = format!("{}\n{}", a.armored_public, b.armored_public);
        let keys = parse_keys(&both).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1].info.fingerprint, b.info.fingerprint);
        assert_eq!(
            armored_public_for_email(&keys, "bob@example.test").map(|k| k.info.fingerprint.clone()),
            Some(b.info.fingerprint.clone())
        );
    }

    #[test]
    fn pgp_passphrase_protected_key() {
        let c = generate("Carol Example", "carol@example.test", Some("correct horse")).unwrap();
        let c_sec = c.armored_secret.clone().unwrap();
        assert!(check_passphrase(&c_sec, "correct horse"));
        assert!(!check_passphrase(&c_sec, "wrong"));
        assert!(!check_passphrase(&c_sec, ""));
        assert!(!check_passphrase("not a key", "x"));

        let data = b"protected";
        let ct = encrypt(data, &[&c.armored_public], Some((&c_sec, "correct horse"))).unwrap();
        let d = decrypt(&ct, &[(&c_sec, "correct horse")], &[]).unwrap();
        assert_eq!(d.data, data);
        assert!(d.signature.unwrap().valid);

        let e = encrypt(data, &[&c.armored_public], Some((&c_sec, "nope"))).unwrap_err();
        assert!(e.contains("passphrase was wrong"), "{e}");
        let e = sign_detached(data, &c_sec, "nope").unwrap_err();
        assert!(e.contains("passphrase was wrong"), "{e}");
        let e = decrypt(&ct, &[(&c_sec, "nope")], &[]).unwrap_err();
        assert!(e.contains("passphrase was wrong"), "{e}");
    }

    #[test]
    fn pgp_garbage_input() {
        assert!(parse_keys("").is_err());
        assert!(parse_keys("hello world").is_err());
        assert!(parse_keys("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n").is_err());
        assert!(parse_keys_bytes(&[0x99, 0x01, 0x02, 0x03]).is_err());
        assert!(parse_keys_bytes(b"").is_err());
        assert!(decrypt("garbage", &[], &[]).is_err());
        assert!(decrypt("-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----\n", &[], &[]).is_err());
        assert!(encrypt(b"x", &["garbage"], None).is_err());
        assert!(encrypt(b"x", &[], None).is_err());
        assert!(sign_detached(b"x", "garbage", "").is_err());
        assert!(generate("No Mail", "not-an-email", None).is_err());
        assert_eq!(canonicalize_crlf(b"a\nb\r\nc\n"), b"a\r\nb\r\nc\r\n");
    }

    /// Keys, a message and a signature MailForge 1.0.3 (rPGP 0.14) wrote.
    #[test]
    fn pgp_what_older_versions_wrote_still_opens() {
        let alice = include_str!("testdata/pgp014-alice-secret.asc");
        let carol = include_str!("testdata/pgp014-carol-secret.asc");
        let message = include_str!("testdata/pgp014-message.asc");
        let signature = include_str!("testdata/pgp014-signature.asc");
        let data = "Hello Carol, \u{0633}\u{06b5}\u{0627}\u{0648}\r\n".as_bytes();
        for (secret, public, pass) in [
            (alice, include_str!("testdata/pgp014-alice-public.asc"), ""),
            (carol, include_str!("testdata/pgp014-carol-public.asc"), "correct horse"),
        ] {
            let (s, p) = (parse_keys(secret).unwrap().remove(0), parse_keys(public).unwrap().remove(0));
            assert!(s.info.is_secret && s.info.can_sign && s.info.can_encrypt);
            assert_eq!((&s.info.fingerprint, &s.info.algorithm), (&p.info.fingerprint, &"Ed25519".to_string()));
            assert!(check_passphrase(secret, pass));
            let d = decrypt(message, &[(secret, pass)], &[include_str!("testdata/pgp014-alice-public.asc")]).unwrap();
            assert_eq!(d.data, data);
            assert!(d.signature.unwrap().valid);
            // And it can still be written to.
            let new = encrypt(data, &[public], Some((secret, pass))).unwrap();
            assert_eq!(decrypt(&new, &[(secret, pass)], &[]).unwrap().data, data);
        }
        assert!(!check_passphrase(carol, ""));
        assert!(verify_detached(data, signature, &[include_str!("testdata/pgp014-carol-public.asc")]).valid);
        assert!(!verify_detached(b"other", signature, &[include_str!("testdata/pgp014-carol-public.asc")]).valid);
    }

    #[test]
    fn pgp_signatures_of_others_on_a_key_do_not_matter() {
        let (a, b) = (alice(), bob());
        let signer = first_secret(b.armored_secret.as_deref().unwrap()).unwrap();
        let mut key = public_keys_from(&a.armored_public).remove(0);
        let mut c = ::pgp::packet::SignatureConfig::v4(
            SignatureType::CertGeneric,
            signer.primary_key.algorithm(),
            HashAlgorithm::Sha256,
        );
        c.hashed_subpackets = vec![::pgp::packet::Subpacket::regular(::pgp::packet::SubpacketData::IssuerFingerprint(
            signer.primary_key.fingerprint(),
        ))
        .unwrap()];
        let user = &mut key.details.users[0];
        let sig = c
            .sign_certification_third_party(
                &signer.primary_key,
                &Password::empty(),
                &key.primary_key,
                ::pgp::types::Tag::UserId,
                &user.id,
            )
            .unwrap();
        user.signatures.push(sig);
        assert!(key.verify_bindings().is_err(), "rPGP itself refuses such a key");
        let k = parse_keys(&armor_public(&key).unwrap()).unwrap().remove(0);
        assert_eq!(k.info.fingerprint, a.info.fingerprint);
    }

    #[test]
    fn pgp_many_signatures_and_hidden_recipients() {
        let (a, b) = (alice(), bob());
        let (a_sec, b_sec) = (a.armored_secret.as_deref().unwrap(), b.armored_secret.as_deref().unwrap());
        let (ka, kb) = (first_secret(a_sec).unwrap(), first_secret(b_sec).unwrap());
        let mut rng = rand::rng();
        let mut m = MessageBuilder::from_bytes("", b"hi".to_vec()).seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
        m.sign(&ka.primary_key, Password::empty(), HashAlgorithm::Sha256);
        m.sign(&kb.primary_key, Password::empty(), HashAlgorithm::Sha256);
        m.encrypt_to_key_anonymous(&mut rng, kb.secret_subkeys[0].key.public_key()).unwrap();
        let text = m.to_armored_string(&mut rng, ArmorOptions::default()).unwrap();
        let d = decrypt(&text, &[(a_sec, ""), (b_sec, "")], &[]).unwrap();
        assert_eq!(d.data, b"hi");
        assert!(d.signature.unwrap().valid);
        let e = decrypt(&text, &[(a_sec, "")], &[]).unwrap_err();
        assert!(e.contains("not encrypted to any of your keys"), "{e}");
    }
}
