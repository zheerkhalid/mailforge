# Changelog

All notable changes to MailForge are listed here, newest first.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version numbers follow [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-23

A full review of the program: lost text, mail that stayed on the server, and things that did nothing.

### Added

- **Send later and snooze at any date and time.** Type `2026-12-31 08:00`, `31.12.2026 8:00` or just `18:30` next to the ready-made choices.
- **The signature follows the address in *From*.** Choosing another sender swaps the signature; one you changed by hand is left alone.
- **The window opens where you left it**, with the same size, and on a screen that is really there.

### Security

- Updated dependencies: security fixes. OpenPGP (rPGP 0.23) brings RSA and elliptic-curve code that no longer gives away parts of a key through timing, and the HTML sanitiser (ammonia 4.2.7) closes a hole with links in formulas. Existing keys and encrypted mail open as before.
- Encrypted messages in the outdated form that does not show whether they were changed on the way are refused, with an explanation.

### Fixed: mail and text that could be lost

- Starting a reply, a new message or a draft while another message was being written threw the open one away. It is saved to Drafts first now, and stays open if it cannot be saved.
- The last words typed just before closing the editor were missing from the draft, and a draft that could not be saved was still reported as saved.
- A copy of a sent message that the server refused to store was dropped. It now goes to *Local folders → Sent, not saved on the server*, and MailForge says so. A missing Sent folder is created.
- POP3 with "remove from the server": messages are on the disk for certain before the server is told to delete them, and a delete the server never confirmed is repeated.
- Changes still waiting to be sent could reach other messages after the server renumbered a folder. They are dropped now, and the messages are shown again.
- Archiving or deleting a conversation in one folder also took its messages in Archive or other folders along.
- Damaged settings were silently replaced by the defaults, which also opened the password lock. The damaged file is kept as `settings.damaged.json` and the lock stays.
- Exporting a folder writes the file completely before it appears under its name, and says how many messages were left out because they are not downloaded.

### Fixed: mail that did not arrive

- A first download that was interrupted never fetched the older messages. It goes on where it stopped, also when you raise the number of days to keep.
- One folder or one message the server refused stopped the whole account.
- **Hidden in the tray, nothing happened:** no notifications for new mail, no snoozed mail coming back, and *Exit* and *Check mail* in the tray menu waited until the window was shown.
- New mail that arrived just before a connection broke skipped the rules and the junk filter.
- Outgoing mail is tried again for about two days when the server cannot be reached; the first delay is reported. A temporary sign-in failure is no longer taken for a wrong password.
- MailForge could stop working right after the computer started.

### Fixed: other

- Rules: actions of later rules that also match are carried out as well, moving comes last, and rules work on mail of which only the headers were downloaded.
- Enter unlocks the password lock and confirms the small dialogs. Notifications show no sender and subject while MailForge is locked.
- Lists: the button for more messages was out of sight (older messages now load when you scroll to the end), and moving with the arrow keys keeps the row in view.
- Dates in the other half of the year were an hour off. "Monday morning" chosen on a Monday meant Tuesday. A scheduled message carries the date it is sent.
- When the web viewer stops, the message or the editor opens again instead of staying empty.
- A signature by `notbob@…` no longer counts for `bob@…`. The CardDAV password is not sent on when the server redirects to another site. Hidden recipients (Bcc) are kept in the draft on the server.
- Tags with a Kurdish or Arabic name can be created. Searches such as `from:Émile` ignore case in every script.
- File names and versions in a link (`report.pdf`) no longer cause a warning about a false address; pictures with `border-width:0` are no longer taken for trackers.
- Importing another mail program's profile reads its Maildir folders too, keeps accounts apart and goes on after a folder that cannot be read.
- OpenPGP: a public key that other people have signed can be imported, and mail that GnuPG encrypted in its own newer format can be read.
- Calendar and contact files with unusual values no longer close MailForge.
- Folders can no longer be renamed onto one another. Errors when opening files and links are shown. Unsubscribing no longer blocks the window. Copies of opened attachments are cleaned up after a day.

## [1.0.3] - 2026-12-19

### Security

- Updated dependencies: security fixes. The ZIP library behind *Back up* and *Restore* (zip 9), the SQLite build (rusqlite 0.44 with SQLite's latest fixes), the XML reader used for account discovery and CardDAV (quick-xml 0.41), the SMTP library (lettre 0.11.26) and JSON handling (serde_json 1.0.157) now carry their upstream security fixes.

### Changed

- The XML reader now hands over `&amp;` and other references separately; account discovery and CardDAV read them the same way as before (spaces around them are kept).
- Building needs Rust 1.91 or newer.

## [1.0.2] - 2026-12-06

Follow-up on the 1.0.1 review: the risks it left open.

### Security

- **The sender badge could be forged.** Any `Authentication-Results` header was believed, so a sender could write "dmarc=pass" into a forged message and get a green *Verified sender* badge. Now a header only counts when it names the account's own receiving server (learned from the server names, known for the large providers, or set under *Server settings → Receiving server name*) and sits above the point where the message entered that server, as shown by the `Received` headers. Anything else is ignored, and the badge then says **Not checked**.
- **Pictures from an allowed sender could be triggered by anyone.** "Always show pictures from …" applied to whatever message carried that address in *From*. Pictures now load by themselves only when the badge verified the sender (DMARC, or DKIM for the sender's domain); otherwise MailForge asks again.

### Fixed

- **A message could be sent twice after a crash.** A message that was being sent when MailForge stopped was sent again on the next start, even if the server had already taken it. MailForge now records the moment the end of the message goes out; a message that may have been delivered is looked up in the Sent folder by Message-ID, and if it is not there you are asked whether to send it again. A connection that breaks right after the message was handed over is treated the same way instead of being retried.
- **A folder deleted on the server deleted its mail here.** Its downloaded messages are now moved to *Local folders → Removed from server* (delete that folder to empty it), and a note says so.
- **Delete in Junk deleted for good, and Shift+Delete did not ask.** Delete in Junk now moves to Trash like everywhere else (for good only when the server has no Trash). Deleting for good — Shift+Delete, or Delete in Trash — always asks first.
- **Big formatted mail froze the window.** Reading, cleaning and laying out a message now happen on a worker thread while the reader shows "Preparing the message…". An 8 MB formatted message took 1.5 s of work, all of it on the window thread (the window did not respond); now that work runs on the worker, and the window thread spends 0.2 ms starting it, microseconds per frame waiting, and 5 ms handing the result to the viewer. The simple viewer (without WebView2) shows the first 3 000 paragraphs and 1 MB of source instead of laying out everything each frame.

### Changed

- **Less memory for big folders.** With 100 000 messages, synchronising held 55 MB (first download) and 63 MB (checking every flag) at its peak (the answers for every message at once, and a second copy of every flag answer). The server is now asked in slices of 2 000 messages and answers are not copied: 7 MB and 13 MB. Lists, conversations and search were already paged (under 1 MB for 500 rows, about 2 MB for 5 000).
- Account settings have a *Sender checks → Receiving server name* field.

## [1.0.1] - 2026-12-05

A review of security, data safety and robustness.

### Security

- **Risky attachments could open without a warning.** A name ending in a dot or a space ("invoice.exe.", "run.js ") was not recognised as a program, but Windows saves it as one. Names are now judged as they are saved. More program types are recognised (for example .appref-ms, .settingcontent-ms, .ps2, .wsc, .mhtml).
- **Hidden file types.** Right-to-left override characters, which can make a program called "photo[RLO]gpj.exe" look like "photoexe.jpg", are removed from attachment names. Reserved Windows names written with spaces or superscript digits ("CON .txt", "COM¹") are made safe as well.
- **Look-alike link warning was skipped.** The warning for links whose text shows another site did not appear when the address was written in a form the viewer normalises (upper case, a default port, no trailing slash, international letters). Links are now compared after normalising.
- **CSS could reach the network.** Escaped CSS (`\75 rl(…)`), comments inside it and `image-set("…")` slipped past the filter that removes web addresses from styles; trackers were then not caught when pictures were allowed. Style text is now read the way a browser reads it, and it can no longer close its own `<style>` element.
- **STARTTLS injection.** Data sent before encryption started (which someone on the network could have inserted) is now refused for IMAP and POP3 instead of being read as if it had come through the encrypted connection.
- **Server settings over plain http.** The unencrypted autoconfig lookup no longer sends your address, and its answer is only used when it points at your own mail domain, so a forged answer cannot send your password elsewhere.
- **OpenPGP.** A good signature from a key that belongs to a different address than the sender's is no longer shown as a checked signature for the sender.

### Fixed

- **Hostile HTML could hang or crash MailForge.** Formatted mail with very deep nesting took minutes to process (200 000 nested elements: over three minutes) or crashed the program while new mail was being saved. Nesting is now limited before the mail is read, and the same message takes well under a second.
- **Mail marked as deleted by another program could be lost.** On servers without UIDPLUS, moving or deleting a message also removed every message another mail program had only marked as deleted. Those messages are now left alone.
- **Undo send could fail to stop a message.** If Undo was pressed at the moment the message was being picked up for sending, MailForge reported "Sending cancelled" while the message still went out. Now a message is either cancelled or sent, never both.
- **Slow first synchronisation of big mailboxes.** Grouping each new message into its conversation searched every message already stored, so storing mail got slower and slower (a 100 000-message mailbox needed well over ten minutes of work on this computer alone). References are now kept in an index; existing databases are updated on first start.
- **Conversation view froze in big mailboxes.** With conversations turned on, the message list of a 100 000-message folder took minutes to build, during which the window did not respond. The newest conversations are now picked first and the list appears at once.
- **Importing twice made duplicates.** Importing the same mbox, .eml or Maildir again now skips messages the folder already has.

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

[1.0.1]: https://github.com/zheerkhalid/mailforge/releases/tag/v1.0.1
[1.0.0]: https://github.com/zheerkhalid/mailforge/releases/tag/v1.0.0
