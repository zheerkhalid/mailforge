<div align="center">

<img src="docs/assets/mailforge-icon.png" alt="MailForge logo" width="128" height="128" />

# MailForge

### Your email, private, fast and on your own computer.

An email program for Windows, written in **Rust**.
MailForge reads and sends mail from any provider that offers IMAP or POP3 and SMTP. It keeps a copy on your PC that you can search instantly, blocks tracking pictures and checks senders. Kurdish, Arabic and other right-to-left text is shown with joined letters and in the right order.

<p>
  <img alt="Version" src="https://img.shields.io/badge/version-1.1.0-14B8A6?style=for-the-badge" />
  <img alt="Platform" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=for-the-badge&logo=windows11&logoColor=white" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-stable-B7410E?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-F5A623?style=for-the-badge" />
  <img alt="EXE size" src="https://img.shields.io/badge/EXE-16.5%20MB-14B8A6?style=for-the-badge" />
</p>

<p>
  <img alt="IMAP" src="https://img.shields.io/badge/IMAP-IDLE%20%C2%B7%20QRESYNC%20%C2%B7%20MOVE-14B8A6?style=flat-square" />
  <img alt="OpenPGP" src="https://img.shields.io/badge/OpenPGP-sign%20%2B%20encrypt-3B82F6?style=flat-square" />
  <img alt="Right to left" src="https://img.shields.io/badge/Kurdish%20%2F%20Arabic-right%20to%20left-8B5CF6?style=flat-square" />
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-10C98F?style=flat-square" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-260%20passing-10C98F?style=flat-square" />
  <img alt="Made by Zheer Khalid" src="https://img.shields.io/badge/made%20by-Zheer%20Khalid-FF5A4E?style=flat-square" />
</p>

[**Features**](#-features) ·
[**Screenshots**](#%EF%B8%8F-screenshots) ·
[**Search**](#-search) ·
[**Download**](#-download) ·
[**Good to know**](#-good-to-know) ·
[**Changelog**](CHANGELOG.md) ·
[**Developer**](#-developer)

<img src="docs/screenshots/main.png" alt="MailForge reading a conversation" width="900" />

</div>

---

> [!NOTE]
> Synchronising, sending, drafts, rules, search and OpenPGP are covered by automated tests against a mail server running on the same computer (an in-process test server and GreenMail in a local container). It has not yet been used day to day with many providers. Please report problems with a particular provider in the issues.

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 📬 Accounts
- IMAP with push for the Inbox (IDLE) and fast resynchronisation (CONDSTORE, QRESYNC, UIDPLUS, MOVE), or POP3
- Settings found from the address alone; a manual form when that fails
- Passwords and app passwords kept in Windows' protected storage (DPAPI)
- Browser sign-in (OAuth2 with PKCE) for Google and Microsoft using **your own** app registration; MailForge ships no client ID
- Several accounts and several addresses per account; one inbox for all of them
- Works offline: changes are queued and sent to the server later

</td>
<td width="50%" valign="top">

### 📖 Reading
- Three panes side by side, list above message, or list only; comfortable or compact rows
- Messages grouped into conversations, across folders
- Formatted mail shown in a locked-down viewer: no scripts, no remote pictures until you allow them, trackers removed. Big messages are prepared in the background, so the window never waits for them
- A sender badge (Verified / Not verified / Failed / Not checked) from the checks of your own mail server only, and warnings for links whose text points somewhere else
- Attachments: open, save, save all; a warning before programs and other risky files
- Meeting invitations with Accept, Maybe and Decline
- Print, save as PDF, save as .eml, view source

</td>
</tr>
<tr>
<td valign="top">

### ✍️ Writing
- Formatted or plain text; reply, reply all, forward and redirect
- Drafts saved as you type, on this computer and in the server's Drafts folder
- Signatures per address (they follow the *From* you choose), templates, address suggestions while you type
- Drag files in; warnings for a forgotten attachment, an empty subject or very large files
- **Undo send** (10 seconds by default) and **send later**, at any date and time
- Right-to-left writing for Kurdish and Arabic
- OpenPGP signing and encryption

</td>
<td valign="top">

### 🗂️ Organising
- Folders: create, rename, delete, empty; drag messages onto them
- Star, tags, archive, snooze until any date and time, quick filters, saved searches
- Rules for new mail (move, tag, star, mark read, archive, junk, delete)
- Junk: the server's Junk folder plus a filter that learns from you
- One-click unsubscribe and block sender
- Undo for moves, deletes and archiving

</td>
</tr>
<tr>
<td valign="top">

### 👥 Contacts
- A local address book, with import and export as vCard and CSV
- Optional CardDAV address book on a server
- People you write to are suggested automatically

</td>
<td valign="top">

### 🖥️ Comfort and safety
- Windows notifications with Mark as read, Archive and Delete buttons
- Tray icon; closing can keep MailForge running
- Keyboard shortcuts for everything, with a cheat sheet (F1)
- Dark and light themes
- Optional password lock after a period of inactivity
- Import mbox, .eml folders, Maildir and the folders of another mail program; export to mbox
- Backup and restore in one zip file
- Optional handler for email links (`mailto:`), off until you turn it on

</td>
</tr>
</table>

## 🖼️ Screenshots

<table>
<tr>
<td width="50%" align="center"><b>Writing a reply</b><br><img src="docs/screenshots/compose.png" alt="Writing a reply" /></td>
<td width="50%" align="center"><b>Kurdish, joined and right to left</b><br><img src="docs/screenshots/kurdish.png" alt="Kurdish message" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>A fake sender, caught</b><br><img src="docs/screenshots/phishing.png" alt="Phishing warning" /></td>
<td width="50%" align="center"><b>Newsletters: trackers removed, pictures blocked, unsubscribe</b><br><img src="docs/screenshots/newsletter.png" alt="Newsletter" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Meeting invitations</b><br><img src="docs/screenshots/invite.png" alt="Invitation" /></td>
<td width="50%" align="center"><b>Arabic</b><br><img src="docs/screenshots/arabic.png" alt="Arabic message" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Adding an account</b><br><img src="docs/screenshots/setup.png" alt="Account setup" /></td>
<td width="50%" align="center"><b>Settings</b><br><img src="docs/screenshots/settings.png" alt="Settings" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Search</b><br><img src="docs/screenshots/search.png" alt="Search" /></td>
<td width="50%" align="center"><b>Contacts</b><br><img src="docs/screenshots/contacts.png" alt="Contacts" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Keyboard shortcuts</b><br><img src="docs/screenshots/shortcuts.png" alt="Keyboard shortcuts" /></td>
<td width="50%" align="center"><b>Light theme</b><br><img src="docs/screenshots/light.png" alt="Light theme" /></td>
</tr>
</table>

<sub>Screenshots use the built-in demo mode (<code>MailForge.exe --demo</code>): invented people, invented addresses, no server. In the screenshots messages are drawn by the simple built-in viewer; the app itself shows formatted mail in the Windows web viewer.</sub>

## 🔎 Search

Type in the search box; results come from the copy on your PC, so they appear at once, also offline. Kurdish and Arabic are found whichever form of a letter you type (ي/ی, ك/ک, ة/ه, Arabic or Persian digits).

| Type | Finds |
|---|---|
| `invoice march` | Both words, anywhere in the message |
| `"annual report"` | The exact phrase |
| `from:sara` `to:omar` `cc:team` | By sender or recipient |
| `subject:launch` | In the subject |
| `filename:pdf` | By attachment name |
| `has:attachment` | With attachments |
| `is:unread` `is:starred` | Unread or starred |
| `tag:finance` | With a tag |
| `after:2026-01` `before:2026-06-30` | By date |

Press the pin next to the search box to keep a search in the folder pane.

## 📥 Download

Get it from the [**latest release**](https://github.com/zheerkhalid/mailforge/releases/latest). What changed in each version is in the [**changelog**](CHANGELOG.md).

| File | What it is |
|---|---|
| `MailForge-Setup.exe` | Per-user installer (no administrator rights) with Start menu shortcut and an uninstaller |
| `MailForge-x.y.z-portable-x64.zip` | Portable: unzip and run |
| `MailForge.exe` | The bare EXE |

Your mail, settings and keys are kept in `%LOCALAPPDATA%\MailForge`. Uninstalling leaves that folder alone, because imported mail may be the only copy.

**Signing in.** Most providers want an *app password* rather than your normal password once two-step sign-in is on: create one in your provider's security settings and type it into MailForge. Browser sign-in for Google and Microsoft accounts works too, but needs an app registration of your own (a free "desktop app" client ID from the provider's developer console), because MailForge does not ship one.

## 🧭 Good to know

- **What is not included:** Exchange-only accounts (EWS or Microsoft Graph without IMAP), a calendar (invitations can be answered, but there is no calendar view), chat, newsgroups and RSS. S/MIME signatures and encryption are not supported yet; OpenPGP is.
- Spell checking in the editor comes from the Windows web viewer and follows your Windows language settings.
- **Sender badge.** Sender checks (DMARC/DKIM/SPF) are read from the `Authentication-Results` header your own mail server adds; MailForge does not do DNS lookups for them. Anyone can write such a header into a message, so a header only counts when
  - it names your account's receiving server (its *authserv-id*): learned from the account's server names (for example `imap.example.com` → anything under `example.com`; Gmail, Outlook/Microsoft 365, iCloud, Yahoo/AOL, Fastmail and Zoho are known), or set by hand under *Settings → Accounts → Server settings → Receiving server name*, and
  - it sits above the point where the message entered your provider's servers: `Received` headers are read from the top; the first one written by your provider's server starts the trusted part and the first one written by any other server ends it. Headers below that point came with the message and are ignored.

  When no header passes both tests, the badge says **Not checked** instead of guessing. This relies on your provider adding a `Received` header when it accepts mail, which every mail server does; mail you imported from files usually shows *Not checked*.
- **Pictures from senders you allow** load by themselves only when the sender is **Verified** by the badge (DMARC, or DKIM for the sender's own domain). Otherwise you are asked again, because anyone can put an allowed address into *From*.
- **Sending is never repeated by itself.** MailForge records when the end of a message is about to go to the server. If the connection breaks at that moment, or MailForge stops, it looks for the message's Message-ID in your Sent folder; if it is not there it asks *"This message may already have been sent: send again?"* instead of sending a second copy.
- **Folders deleted on the server** (by another program or on the web) are not deleted here silently: their downloaded messages move to *Local folders → Removed from server*, which you can delete when you no longer need it. Messages that were never downloaded (headers only) cannot be kept.
- **Delete** moves to Trash everywhere, Junk included. Deleting in Trash, **Shift+Delete**, and Delete in Junk on a server without a Trash folder remove mail for good, and always ask first.
- **Big mailboxes.** Tested with 100 000 messages: lists, conversations and search answer in well under a second, and synchronising holds a few MB of memory at a time whatever the folder size (fetched in slices of 2 000).
- **Sent mail the server does not store:** when the server refuses the copy for its Sent folder, it is kept in *Local folders → Sent, not saved on the server*.
- A notification clicked after MailForge was closed does not start it again.
- Formatted mail and the editor need the Microsoft Edge WebView2 runtime, which Windows 10 and 11 normally have. Without it, MailForge falls back to its simple viewer and a plain-text editor.
- The folders of another mail program can be imported by pointing MailForge at its profile folder; MailForge never looks for them by itself.

## 🏗️ Build from source

Requires Rust (stable, MSVC toolchain) on Windows.

```powershell
git clone https://github.com/zheerkhalid/mailforge
cd mailforge
cargo build --release
# -> target\release\MailForge.exe
cargo test
# installer + portable zip + EXE in .\dist (honours CARGO_TARGET_DIR):
powershell -ExecutionPolicy Bypass -File scripts\package.ps1
```

| Command | What it does |
|---|---|
| `MailForge.exe --demo` | Invented accounts and mail; nothing is sent or fetched |
| `MailForge.exe mailto:someone@example.com` | Opens a new message from an email link |
| `MailForge.exe --compose to=a@example.com subject=Hello` | Opens a new message with these fields |
| `MailForge.exe --tray` | Starts hidden in the notification area |
| `MailForge.exe --selftest` | Syncs, flags, moves and sends against a mail server that runs inside MailForge on 127.0.0.1 |

The tests never contact a real mail server: they use an IMAP/SMTP/POP3 server written for the tests that runs inside the test process. One extra test runs against [GreenMail](https://greenmail-mail-test.github.io/greenmail/) in a local container when `MF_GREENMAIL=1` is set (see `tests/greenmail.rs`).

The icon is drawn in code at build time. The C runtime is linked statically, so the EXE runs on a clean Windows install.

## 👨‍💻 Developer

<table>
<tr>
<td align="center" width="140">
  <a href="https://zheer.dev">
    <img src="docs/assets/zheer-logo.png" alt="Zheer Khalid logo" width="110" />
  </a>
</td>
<td>

**Designed and developed by [Zheer Khalid](https://zheer.dev)**

🌐 Website: **[zheer.dev](https://zheer.dev)**  
🐙 GitHub: **[@zheerkhalid](https://github.com/zheerkhalid)**  
🧩 Also by Zheer: **[FindForge](https://github.com/zheerkhalid/findforge)**, **[SnapForge](https://github.com/zheerkhalid/snapforge)**, **[KeepForge](https://github.com/zheerkhalid/keepforge)**, **[UnForge](https://github.com/zheerkhalid/unforge)** and **[ForgeDock](https://github.com/zheerkhalid/forgedock)**

If MailForge is useful to you, a ⭐ on the repo is appreciated.

</td>
</tr>
</table>

## 📄 License

MIT © 2026 [Zheer Khalid](https://zheer.dev). See [`LICENSE`](LICENSE).

<div align="center">
<sub>Built with 🦀 Rust and ❤️ by <a href="https://zheer.dev">zheer.dev</a></sub>
</div>
