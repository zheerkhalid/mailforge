//! OpenPGP keys kept in the database. Secret keys are additionally protected
//! with Windows DPAPI (and with their own passphrase, if they have one).

use crate::pgp::{KeyInfo, ParsedKey};
use crate::store::Store;
use rusqlite::params;

#[derive(Clone, Debug)]
pub struct Key {
    pub info: KeyInfo,
    pub public: String,
    pub has_secret: bool,
}

fn upsert(store: &Store, k: &ParsedKey) -> Result<(), String> {
    let info = serde_json::to_string(&k.info).map_err(|e| e.to_string())?;
    let secret = match &k.armored_secret {
        Some(s) => Some(crate::sys::protect(s.as_bytes()).map_err(|e| format!("Could not protect the secret key: {e}"))?),
        None => None,
    };
    let emails = k.info.emails.join(" ");
    // Importing a public key must not drop a secret key we already have.
    store
        .conn
        .execute(
            "INSERT INTO pgp_keys(fingerprint, emails, info, public, secret, created) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(fingerprint) DO UPDATE SET emails=?2, info=?3, public=?4, secret=coalesce(?5, secret)",
            params![k.info.fingerprint, emails, info, k.armored_public, secret, crate::util::now()],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Imports every key in an armored or binary key file. Returns how many.
pub fn import(store: &Store, data: &[u8]) -> Result<usize, String> {
    let keys = crate::pgp::parse_keys_bytes(data)?;
    for k in &keys {
        upsert(store, k)?;
    }
    Ok(keys.len())
}

/// Creates a new key pair for an address.
pub fn generate(store: &Store, name: &str, email: &str, passphrase: Option<&str>) -> Result<KeyInfo, String> {
    let k = crate::pgp::generate(name, email, passphrase.filter(|p| !p.is_empty()))?;
    upsert(store, &k)?;
    Ok(k.info)
}

pub fn list(store: &Store) -> Vec<Key> {
    let mut st = match store.conn.prepare("SELECT info, public, secret IS NOT NULL FROM pgp_keys ORDER BY created DESC") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?)))
        .map(|rows| rows.flatten().filter_map(|(i, public, has_secret)| serde_json::from_str(&i).ok().map(|info| Key { info, public, has_secret })).collect())
        .unwrap_or_default()
}

pub fn delete(store: &Store, fingerprint: &str) {
    let _ = store.conn.execute("DELETE FROM pgp_keys WHERE fingerprint=?", [fingerprint]);
}

pub fn secret(store: &Store, fingerprint: &str) -> Option<String> {
    let blob: Vec<u8> = store.conn.query_row("SELECT secret FROM pgp_keys WHERE fingerprint=? AND secret IS NOT NULL", [fingerprint], |r| r.get(0)).ok()?;
    crate::sys::unprotect(&blob).ok().and_then(|b| String::from_utf8(b).ok())
}

/// The newest usable public key for an address.
pub fn public_for(store: &Store, email: &str) -> Option<Key> {
    let e = email.trim().to_lowercase();
    let now = crate::util::now();
    list(store).into_iter().find(|k| k.info.emails.iter().any(|x| *x == e) && k.info.expires.is_none_or(|x| x > now))
}

/// The secret key for one of our addresses.
pub fn secret_for(store: &Store, email: &str) -> Option<(Key, String)> {
    let k = public_for(store, email).filter(|k| k.has_secret)?;
    let s = secret(store, &k.info.fingerprint)?;
    Some((k, s))
}

pub fn all_secrets(store: &Store) -> Vec<String> {
    list(store).into_iter().filter(|k| k.has_secret).filter_map(|k| secret(store, &k.info.fingerprint)).collect()
}

pub fn all_public(store: &Store) -> Vec<String> {
    list(store).into_iter().map(|k| k.public).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip() {
        let s = Store::open_temp("keyring").unwrap();
        let info = generate(&s, "Alice Example", "alice@example.test", Some("pass")).unwrap();
        let keys = list(&s);
        assert_eq!(keys.len(), 1);
        assert!(keys[0].has_secret);
        let (k, sec) = secret_for(&s, "Alice@example.test").unwrap();
        assert_eq!(k.info.fingerprint, info.fingerprint);
        assert!(crate::pgp::check_passphrase(&sec, "pass"));
        // Re-importing only the public key keeps the secret.
        import(&s, k.public.as_bytes()).unwrap();
        assert!(list(&s)[0].has_secret);
        assert!(public_for(&s, "bob@example.test").is_none());
        delete(&s, &info.fingerprint);
        assert!(list(&s).is_empty());
    }
}
