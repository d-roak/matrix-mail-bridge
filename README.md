# matrix-mail-bridge

Mirrors the owner's mailboxes into Matrix, both ways. Rust appservice that talks JMAP to Stalwart over HTTP and the client-server API to Tuwunel. No IMAP, SMTP or MIME code.

Single user by design: one Matrix owner, any number of that owner's mailboxes.

## Behaviour

| Mail side | Matrix side |
| --- | --- |
| A JMAP thread | One room, named after the subject. The owner is the only person invited; sender ghosts join it. |
| New Inbox mail with no In-Reply-To and no References | If its JMAP thread has no room, it joins the room whose last received mail has the same sender address and the same subject (`Re:`, `Fwd:`, `FW:`, `AW:` prefixes and spacing ignored, any case) and arrived at most 30 days earlier; with several such rooms, the most recently active one. Otherwise it gets a room as above. |
| A sender address | One ghost, `@mail_<address>`. Its display name is the address. |
| New Inbox mail | Plain text message with From, To, Cc, Subject, then the body. |
| Attachments | Files in the room, up to 10 per email and 20 MiB each. |
| Mail sent from another client, in a bridged thread | A notice from `@mailbot`. |
| Junk, Trash, Drafts, other folders | Not bridged. Archive is read only by history import. |
| All thread rooms | Listed in one Matrix space named "Email". |

Servers thread by In-Reply-To and References only, so automated senders that set neither (application receipts, recruiters) start a new JMAP thread with every message. The bridge folds those into the earlier room, and records the new thread as that room's, so the owner's replies, which carry In-Reply-To, land there too. Mail with either header, the owner's own mail, mail of another mailbox and history import are never merged, and rooms that already exist are not merged afterwards.

Only mail received after the account's first start is copied. `MMB_BACKFILL` (0 to 50, default 0) adds that many of the newest Inbox emails on the first run.

## Encryption

Set `MMB_ENCRYPT=true`. The bot gets a device whose keys live in `/state/crypto`; new thread rooms are created encrypted. It cannot be turned off again while encrypted rooms exist. Losing the state volume loses the bot's keys: replies in those rooms stop working.

## History import

Off by default. Set `MMB_HISTORY_SINCE=2026-05-30` (UTC date) to import older mail from Inbox, Archive and Sent. `MMB_HISTORY_LIMIT` caps the number of emails per account, counted over all runs. Raise or remove it and restart to continue.

- Whole threads only, newest first, so a capped run can stop short of the limit. A thread longer than the room left is passed over.
- Threads with no received mail are skipped. Junk, Trash and Drafts are excluded.
- Events carry the mail date. A room is shown to you once it is filled, and is marked read through the double puppet. Without it you get an invite per room and unread counts.
- Runs in slices of about 2 seconds between live syncs. Progress is logged as counts.
- Import never sends mail. A plain reply still targets the latest received sender by mail date, among messages that were in the room when you wrote.

## Replying

- A normal message goes to **one address**: the From of the email you replied to. Without a Matrix reply, it is the From of the latest received email that was in the room when you wrote.
- `!replyall your text` also includes the original To and Cc, minus your own addresses. Refused above 50 recipients.
- `Reply-To` is ignored. The room message says so when it differs from From.
- After each send, `@mailbot` posts who it went to.
- To answer your own sent message, start with `!replyall`.
- Any other message starting with `!` is refused, so `!replyal` is not mailed.

A reply is submitted at most once. If the answer from the mail server is lost, or the bridge stops mid-send, the room says the result is unknown and you check the Sent folder yourself. Replies that could not be submitted within 10 minutes are dropped with a notice.

Refused with a notice: encrypted events in unencrypted rooms, plain messages in encrypted ones, files and images, edits, deletions, reactions, Matrix threads. The bridge never replies on its own.

## Deploy

On the mail/Matrix host, as root.

1. Create an app password for `me@droak.sh` in Stalwart. It needs JMAP mail and submission access.
2. Copy this repository to `/opt/matrix/mailbridge/src`.
3. Tokens, registration and accounts:

        cd /opt/matrix
        umask 077
        as=$(openssl rand -hex 32); hs=$(openssl rand -hex 32)
        sed "s/CHANGE_ME_AS_TOKEN/$as/; s/CHANGE_ME_HS_TOKEN/$hs/" mailbridge/src/appservice/mail.example.yaml > appservices/mail.yaml
        dp=$(awk '$1=="as_token:"{print $2}' appservices/doublepuppet.yaml)
        printf 'MMB_AS_TOKEN=%s\nMMB_HS_TOKEN=%s\nMMB_DOUBLEPUPPET_TOKEN=as_token:%s\n' "$as" "$hs" "$dp" > mailbridge/env
        install -o root -g 65532 -m 0640 mailbridge/src/accounts.example mailbridge/accounts
        $EDITOR mailbridge/accounts      # put the app password in

    `doublepuppet.yaml` is the one `setup-bridges.py init me` writes. If it does not exist, fill in `appservice/doublepuppet.example.yaml`, or leave the token out and accept room invites by hand.

4. Merge `compose.snippet.yml` into `compose.yml`.
5. Start. Tuwunel reads registrations only at startup, and its new network alias needs a recreate:

        docker compose config --quiet
        docker compose build mailbridge
        docker compose up -d --force-recreate tuwunel
        docker compose up -d mailbridge
        docker compose logs -f mailbridge   # expect "bridge started", then "account initialised"

Name the services in `up`. A bare `docker compose up -d` also starts Telegram, which may still lack API keys.

To add another mailbox, append a line to the accounts file and restart `mailbridge`. It gets its own first-start cutoff, so imported history stays out.

## Settings

See `.env.example`. Unknown `MMB_` variables, out-of-range values and malformed account lines stop the bridge at startup.

## Limitations

- New and young. No independent security review, no `cargo audit`, no release.
- Tested end to end only against throwaway Stalwart v1.2.1 and Tuwunel v2.1.0. No other JMAP server or homeserver has been tried, and delivery to outside domains is untested.
- One Matrix owner. No multi-user setup.
- Rooms made before encryption was turned on stay unencrypted.
- Room names (the subject) and sender addresses are room state, which Matrix does not encrypt.
- A new login of yours can read old encrypted mail only if your client restores the keys from its key backup.
- Clients may show a warning on messages from sender ghosts, because the bot's device encrypts for them.
- At most 10 replies wait in the queue.
- History import scans the whole window in one step each time its settings change. Replies wait during the scan.
- No license yet.
- Polls every 15 seconds. No JMAP push.
- Only Inbox and Sent count. Mail that a Sieve rule files elsewhere is not bridged.
- Plain text only. HTML loses layout and images; link targets are printed after the link text.
- Bodies are cut at 24,000 bytes, header blocks at 6,000.
- Matrix messages carry the time the bridge posted them, not the mail date.
- Replies are plain text with no quoted history, no attachments and no signature. New threads cannot be started from Matrix.
- Read state, deletes, moves and flags are not synced.
- Attachment names reach the room, but inline images arrive as files too.
- Without Reply-To support, answering a contact form or `noreply` sender needs a mail client.
- If Stalwart cannot calculate changes (state lost, restore), the bridge re-reads mail received since one hour before the last complete sync. Older mail moved into the Inbox during that gap is missed. After a long gap this posts everything that arrived in it.
- A long catch-up delays outgoing replies until it finishes.
- If Stalwart refuses the login, the account is retried hourly to stay clear of its auto-ban. Restart the bridge after fixing the password.
- Losing the `mailbridge_state` volume resets the cutoff. Threads reuse their old rooms (matched by alias) when new mail arrives; replies in a room work again only after that.
- No backups.

## Security notes

- Whoever controls the owner's Matrix account can send mail as every configured mailbox. The accounts file and the state volume are as sensitive as the mailboxes.
- With `MMB_ENCRYPT=true`, new thread rooms are encrypted up to the bridge: message bodies, headers and attachments are unreadable in the homeserver's database. The keys, the mail passwords and the mail itself are on the same host, so root there reads everything. Whoever controls the homeserver can also add a device to your account and receive new keys.
- In an encrypted room a reply is mailed only if it was encrypted by a device of yours. Plain messages and anything that cannot be decrypted within 2 minutes are refused.
- Without encryption, mail text and attachments are stored on the homeserver in the clear.
- The double puppet `as_token` can act as the owner. The bridge uses it only to join rooms and never posts as the owner.
- Email is untrusted. It is posted as plain text with `m.mentions` empty, attachments are always `m.file`, and the bridge ignores every event sent by its own users, so mail content cannot trigger a command or a send.
- Ghost names are addresses. Sender display names appear next to the real address, with angle brackets removed and `@` rewritten. The From header itself can still be forged; the bridge does not show SPF, DKIM or DMARC results.
- Mail with no threading headers from the same address and subject also joins that room, so a forged From and subject get a message in without quoting anything.
- Anyone who can get mail into a thread (by quoting its message ids in its headers) shows up in that room, and a message without a Matrix reply then goes to them. Reply to the specific message when it matters. Mail in the Inbox that claims your own address is never the default target.
- Matrix clients may linkify URLs and, depending on their settings, fetch previews. Turn URL previews off in these rooms if that matters. The bridge fetches nothing from email content.
- JMAP runs over plain HTTP inside the Docker network. Session URLs are rewritten to `MMB_JMAP_URL`, so the app password is sent nowhere else.
- Anything on the `web` network can reach port 29330. Transactions require the `hs_token`; `/health` is open.
- Logs hold account addresses, room ids and error types. No bodies, subjects or secrets. The state database stores headers (addresses, subjects) and, until it is sent, the text of a pending reply.
- Container: uid 65532, read-only root, no capabilities.

## Comparison

Read from each project's source on 2026-11-27. None of the alternatives was run. "Unknown" means we found no answer.

| | matrix-mail-bridge | [jmap-matrix-bridge](https://github.com/palebluebytes/jmap-matrix-bridge) | [matrimail](https://github.com/Leicas/matrimail) | [postmoogle](https://github.com/etkecc/postmoogle) |
| --- | --- | --- | --- | --- |
| Language | Rust | Rust | Go (mautrix bridgev2) | Go |
| License | none yet | MIT or Apache-2.0 | AGPL-3.0 | AGPL-3.0 |
| Mail protocol | JMAP | JMAP | IMAP and SMTP, or Gmail API | its own SMTP server |
| Rooms | per thread | per thread, in a space | per thread | per mailbox |
| Users | one owner, several mailboxes | multi-user | several accounts per user | multi-user |
| Start a new mail | no | yes | yes | yes |
| Default reply goes to | sender of one email | the room's contact | everyone (reply-all) | everyone (reply-all) |
| Send attachments | no | yes (files, images) | yes | no |
| Receive attachments | yes | yes | yes | yes |
| HTML mail | plain text | plain, links or rich | formatted | formatted |
| New mail arrives by | 15 s polling | JMAP push | IMAP IDLE, or 30 s polling for Gmail | SMTP delivery |
| Read state sync | no | both ways | unknown | no |
| Encrypted rooms | yes, up to the bridge | no | claimed in its README | yes |
| Failed sends | retried only before submission, never submitted twice | durable queue, 10 attempts | reported in the room | queued for temporary errors |
| Latest release | none | v0.5.9 (2026-09-30) | v1.9.3 (2026-06-03) | v0.9.31 (2026-04-25) |

If you want features, start with jmap-matrix-bridge (JMAP) or matrimail (IMAP). postmoogle receives mail itself, so it replaces part of a mail server. This bridge is for one person who wants replies narrow by default, no automatic resend and a small surface.

## Development

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo test --test e2e -- --ignored    # Docker; throwaway Stalwart v1.2.1 and Tuwunel v2.1.0

The end-to-end test removes its containers. Its mail stays between local `example.test` accounts, and the Stalwart container has no working DNS. On native Linux set `MMB_IT_BIND=0.0.0.0:0`.
