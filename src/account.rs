//! Accounts, identities and their settings.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Security {
    /// Implicit TLS (IMAPS 993, SMTPS 465, POP3S 995).
    #[default]
    Tls,
    /// Plain connection upgraded with STARTTLS (IMAP 143, submission 587).
    StartTls,
    /// No encryption: only allowed for servers on this computer.
    Plain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AuthStyle {
    #[default]
    Password,
    OAuth2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OAuthProvider {
    Google,
    Microsoft,
}

impl OAuthProvider {
    pub fn label(self) -> &'static str {
        match self {
            OAuthProvider::Google => "Google",
            OAuthProvider::Microsoft => "Microsoft",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Kind {
    #[default]
    Imap,
    Pop3,
    /// Local folders only (imports, archives); nothing is synchronised.
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: String,
    pub auth: AuthStyle,
    /// Accept a certificate Windows does not trust (self-hosted servers).
    #[serde(default)]
    pub accept_invalid_certs: bool,
}

impl Server {
    /// "imap.example.test:993 (TLS)".
    pub fn describe(&self) -> String {
        let sec = match self.security {
            Security::Tls => "TLS",
            Security::StartTls => "STARTTLS",
            Security::Plain => "no encryption",
        };
        format!("{}:{} ({sec})", self.host, self.port)
    }

    /// Plain connections are only allowed to this computer.
    pub fn plain_allowed(&self) -> bool {
        let h = self.host.to_ascii_lowercase();
        h == "localhost" || h == "127.0.0.1" || h == "::1" || h.ends_with(".localhost")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Identity {
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub reply_to: String,
    /// Plain-text signature (also used for the formatted composer).
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub bcc_self: bool,
    /// Start new messages right to left (Kurdish, Arabic…).
    #[serde(default)]
    pub rtl: bool,
    /// Sign outgoing mail with OpenPGP by default.
    #[serde(default)]
    pub pgp_sign: bool,
    /// Encrypt with OpenPGP whenever keys for all recipients are known.
    #[serde(default)]
    pub pgp_encrypt: bool,
}

impl Identity {
    /// `"Alice Example" <alice@example.test>`, or just the address.
    pub fn mailbox(&self) -> String {
        format_mailbox(&self.name, &self.email)
    }
}

/// "Name <addr>" with the name quoted when needed.
pub fn format_mailbox(name: &str, email: &str) -> String {
    let name = name.trim();
    if name.is_empty() {
        email.to_string()
    } else if name.chars().any(|c| ",;:<>@\"()[]\\.".contains(c)) {
        format!("\"{}\" <{}>", name.replace('\\', "\\\\").replace('"', "\\\""), email)
    } else {
        format!("{name} <{email}>")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Download {
    /// Whole messages, for reading offline.
    All,
    /// Whole messages up to this many kilobytes; bigger ones when opened.
    UpTo(u32),
    /// Headers only; bodies when opened.
    HeadersOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSettings {
    /// Minutes between checks of folders other than the Inbox.
    pub interval_minutes: u32,
    /// Push for the Inbox (IMAP IDLE) when the server supports it.
    pub idle: bool,
    pub download: Download,
    /// Only messages from the last N days (0 = all).
    pub days: u32,
    /// POP3: leave messages on the server.
    #[serde(default = "yes")]
    pub leave_on_server: bool,
}

fn yes() -> bool {
    true
}

impl Default for SyncSettings {
    fn default() -> Self {
        SyncSettings {
            interval_minutes: 10,
            idle: true,
            download: Download::UpTo(4096),
            days: 0,
            leave_on_server: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    #[serde(default)]
    pub id: i64,
    /// What the folder pane shows, e.g. "Work".
    pub name: String,
    pub kind: Kind,
    pub incoming: Server,
    pub outgoing: Server,
    pub identities: Vec<Identity>,
    #[serde(default)]
    pub sync: SyncSettings,
    #[serde(default)]
    pub oauth: Option<OAuthProvider>,
    /// RGB colour shown next to the account's mail in the unified views.
    #[serde(default = "default_color")]
    pub color: [u8; 3],
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The server saves sent mail itself (Gmail), so no copy is uploaded.
    #[serde(default)]
    pub server_saves_sent: bool,
    /// The names the account's receiving servers sign their
    /// Authentication-Results headers with (authserv-id), e.g. "mx.example.com".
    /// Empty: learned from the server names (see [`crate::mime::AuthTrust`]).
    #[serde(default)]
    pub authserv_ids: Vec<String>,
}

impl Default for Account {
    fn default() -> Self {
        Account {
            id: 0,
            name: String::new(),
            kind: Kind::Imap,
            incoming: Server::default(),
            outgoing: Server::default(),
            identities: Vec::new(),
            sync: SyncSettings::default(),
            oauth: None,
            color: default_color(),
            enabled: true,
            server_saves_sent: false,
            authserv_ids: Vec::new(),
        }
    }
}

fn default_color() -> [u8; 3] {
    [0x14, 0xb8, 0xa6]
}

pub const ACCOUNT_COLORS: [[u8; 3]; 8] = [
    [0x14, 0xb8, 0xa6],
    [0x3b, 0x82, 0xf6],
    [0xf5, 0x9e, 0x0b],
    [0xec, 0x48, 0x99],
    [0x8b, 0x5c, 0xf6],
    [0x22, 0xc5, 0x5e],
    [0xef, 0x44, 0x44],
    [0x06, 0xb6, 0xd4],
];

impl Account {
    pub fn primary(&self) -> Option<&Identity> {
        self.identities.first()
    }

    pub fn email(&self) -> String {
        self.primary().map(|i| i.email.clone()).unwrap_or_default()
    }

    /// Every address of this account, lowercased.
    pub fn addresses(&self) -> Vec<String> {
        self.identities.iter().map(|i| i.email.to_lowercase()).collect()
    }

    /// The identity a reply should come from, given the addresses a message was sent to.
    pub fn identity_for(&self, recipients: &[String]) -> usize {
        for (i, id) in self.identities.iter().enumerate() {
            if recipients.iter().any(|r| r.eq_ignore_ascii_case(&id.email)) {
                return i;
            }
        }
        0
    }

    /// Checks that the settings make sense before saving.
    pub fn validate(&self) -> Result<(), String> {
        if self.identities.is_empty() || !crate::util::looks_like_email(&self.identities[0].email) {
            return Err("Enter a valid email address.".into());
        }
        if self.kind == Kind::Local {
            return Ok(());
        }
        for (what, s) in [("incoming", &self.incoming), ("outgoing", &self.outgoing)] {
            if s.host.trim().is_empty() {
                return Err(format!("Enter the {what} server name."));
            }
            if s.port == 0 {
                return Err(format!("Enter the {what} server port."));
            }
            if s.security == Security::Plain && !s.plain_allowed() {
                return Err(format!(
                    "The {what} server must use TLS or STARTTLS. Unencrypted connections are only allowed to this computer."
                ));
            }
            if s.auth == AuthStyle::OAuth2 && self.oauth.is_none() {
                return Err("Choose Google or Microsoft for sign-in.".into());
            }
        }
        Ok(())
    }

    /// Key under which the incoming password (or OAuth tokens) are kept.
    pub fn secret_key(&self, what: &str) -> String {
        format!("account:{}:{what}", self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailboxes_are_quoted_when_needed() {
        assert_eq!(format_mailbox("Alice", "a@example.test"), "Alice <a@example.test>");
        assert_eq!(format_mailbox("Example, Alice", "a@example.test"), "\"Example, Alice\" <a@example.test>");
        assert_eq!(format_mailbox("", "a@example.test"), "a@example.test");
        assert_eq!(format_mailbox("ژیار", "z@example.test"), "ژیار <z@example.test>");
    }

    #[test]
    fn validation() {
        let mut a = Account {
            name: "Test".into(),
            identities: vec![Identity { name: "A".into(), email: "a@example.test".into(), ..Default::default() }],
            incoming: Server { host: "imap.example.test".into(), port: 993, ..Default::default() },
            outgoing: Server { host: "smtp.example.test".into(), port: 465, ..Default::default() },
            ..Default::default()
        };
        assert!(a.validate().is_ok());
        a.incoming.security = Security::Plain;
        assert!(a.validate().is_err());
        a.incoming.host = "127.0.0.1".into();
        assert!(a.validate().is_ok());
        a.identities[0].email = "nope".into();
        assert!(a.validate().is_err());
        let ids = Account {
            identities: vec![
                Identity { email: "a@example.test".into(), ..Default::default() },
                Identity { email: "alias@example.test".into(), ..Default::default() },
            ],
            ..Default::default()
        };
        assert_eq!(ids.identity_for(&["Alias@Example.test".into()]), 1);
        assert_eq!(ids.identity_for(&["x@example.test".into()]), 0);
    }
}
