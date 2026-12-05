# Changelog

All notable changes to MailForge are listed here, newest first.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version numbers follow [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-05

The first release.

### Added

- **Accounts.**
  - IMAP with IDLE push for the Inbox. CONDSTORE and QRESYNC for fast resynchronisation; UIDPLUS and MOVE; a fallback for basic servers.
  - POP3, with "leave messages on the server".
  - SMTP with SSL/TLS or STARTTLS.
  - Several accounts, several addresses per account, and one inbox for all of them.
- **Setup from the address alone.** MailForge's own table of large providers, the provider's settings file, the public provider database, Autodiscover, DNS SRV records and common server names are tried in turn. A manual form is available when none of them work.
- **Sign-in.** Passwords and app passwords are stored with Windows DPAPI. Browser sign-in (OAuth2 with PKCE) for Google and Microsoft uses a client ID you register yourself.
- **Offline first.** Mail is stored in a local SQLite database (WAL) plus one `.eml` file per message. Flags, moves and deletes are queued and sent to the server when it can be reached.
- **Reading.**
  - Three layouts and conversations across folders.
  - Formatted mail in a locked-down WebView2 viewer: no scripts, remote pictures blocked until allowed, trackers removed. A built-in viewer is used when WebView2 is missing.
  - Badges for the sender checks (DMARC/DKIM/SPF), warnings for look-alike links, and warnings before opening risky attachments.
  - Answers to meeting invitations.
  - Print, save as PDF, save as .eml, and view source.
- **Writing.**
  - Formatted or plain text, with reply, reply all, forward and redirect.
  - Drafts saved as you type and uploaded to the server's Drafts folder.
  - Signatures, templates and address suggestions.
  - Attachments by dragging, with reminders for forgotten attachments and empty subjects.
  - Undo send, send later and a read-receipt request.
  - Right-to-left writing.
- **Organising.**
  - Folders, with drag and drop.
  - Star, tags, archive, snooze, quick filters and saved searches.
  - Rules for new mail.
  - Junk filtering: the server's Junk folder plus a filter that learns from your choices.
  - One-click unsubscribe (RFC 8058) or an unsubscribe message, and blocking senders.
  - Undo for moves.
- **Search** of the local copy (SQLite FTS5), with `from:`, `to:`, `subject:`, `has:attachment`, `is:unread`, `tag:`, `after:` and `before:`. Kurdish and Arabic letter variants and digits are matched.
- **OpenPGP:** create and import keys, sign, encrypt, decrypt and verify (PGP/MIME).
- **Contacts:** a local address book, vCard and CSV import and export, and CardDAV.
- **Import and export.**
  - Import mbox files, folders of `.eml` files, Maildir, and the profile folder of another mail program.
  - Export a folder to mbox.
  - Backup and restore.
- **Desktop.**
  - Windows notifications with action buttons, and a tray icon with an unread dot.
  - Start with Windows, a single running copy, and keyboard shortcuts with a cheat sheet.
  - Dark and light themes, and an optional password lock.
- **Email links.** An opt-in `mailto:` handler, plus `MailForge.exe mailto:…` and `--compose` on the command line.
- Kurdish, Arabic and other right-to-left text drawn by Windows (Uniscribe): letters joined, lines in the right order, punctuation on the correct side.
- `--demo` mode with invented mail, and `--selftest` against a mail server that runs inside the program on 127.0.0.1.

[1.0.0]: https://github.com/zheerkhalid/mailforge/releases/tag/v1.0.0
