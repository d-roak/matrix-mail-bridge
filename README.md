# matrix-mail-bridge

Mirrors the owner's mailboxes into Matrix, both ways. Rust appservice that talks JMAP to Stalwart over HTTP and the client-server API to Tuwunel. No IMAP, SMTP or MIME code.

Single user by design: one Matrix owner, any number of that owner's mailboxes.

## Behaviour

| Mail side | Matrix side |
| --- | --- |
| A JMAP thread | One room, named after the subject. Only the owner is invited. |
| A sender address | One ghost, `@mail_<address>`. Its display name is the address. |
| New Inbox mail | Plain text message with From, To, Cc, Subject, then the body. |
| Attachments | Files in the room, up to 10 per email and 20 MiB each. |
| Mail sent from another client, in a bridged thread | A notice from `@mailbot`. |
| Junk, Trash, Drafts, other folders | Not bridged. |

Only mail received after the account's first start is copied. `MMB_BACKFILL` (0 to 50, default 0) adds that many of the newest Inbox emails on the first run.

## Replying

- A normal message goes to **one address**: the From of the email you replied to. Without a Matrix reply, it is the From of the latest received email that was in the room when you wrote.
- `!replyall your text` also includes the original To and Cc, minus your own addresses. Refused above 50 recipients.
- `Reply-To` is ignored. The room message says so when it differs from From.
- After each send, `@mailbot` posts who it went to.
- To answer your own sent message, start with `!replyall`.
- Any other message starting with `!` is refused, so `!replyal` is not mailed.

A reply is submitted at most once. If the answer from the mail server is lost, or the bridge stops mid-send, the room says the result is unknown and you check the Sent folder yourself. Replies that could not be submitted within 10 minutes are dropped with a notice.

Refused with a notice: encrypted events, files and images, edits, deletions, reactions, Matrix threads. The bridge never replies on its own.

## Deploy

On the mail/Matrix host, as root. Nothing here has been run on the server.

1. Create an app password for `yuta@droak.sh` in Stalwart. It needs JMAP mail and submission access.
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

To add `me@droak.sh`, append a line to the accounts file and restart `mailbridge`. It gets its own first-start cutoff, so imported history stays out.

## Settings

See `.env.example`. Unknown `MMB_` variables, out-of-range values and malformed account lines stop the bridge at startup.

## Limits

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
- Rooms are unencrypted. Mail text and attachments are stored on the homeserver in the clear.
- The double puppet `as_token` can act as the owner. The bridge uses it only to join rooms and never posts as the owner.
- Email is untrusted. It is posted as plain text with `m.mentions` empty, attachments are always `m.file`, and the bridge ignores every event sent by its own users, so mail content cannot trigger a command or a send.
- Ghost names are addresses. Sender display names appear next to the real address, with angle brackets removed and `@` rewritten. The From header itself can still be forged; the bridge does not show SPF, DKIM or DMARC results.
- Anyone who can get mail into a thread (by quoting its message ids in its headers) shows up in that room, and a message without a Matrix reply then goes to them. Reply to the specific message when it matters. Mail in the Inbox that claims your own address is never the default target.
- Matrix clients may linkify URLs and, depending on their settings, fetch previews. Turn URL previews off in these rooms if that matters. The bridge fetches nothing from email content.
- JMAP runs over plain HTTP inside the Docker network. Session URLs are rewritten to `MMB_JMAP_URL`, so the app password is sent nowhere else.
- Anything on the `web` network can reach port 29330. Transactions require the `hs_token`; `/health` is open.
- Logs hold account addresses, room ids and error types. No bodies, subjects or secrets. The state database stores headers (addresses, subjects) and, until it is sent, the text of a pending reply.
- Container: uid 65532, read-only root, no capabilities.

## Alternatives

Checked on 2026-11-27 from their repository pages; none were tried.

- [jmap-matrix-bridge](https://github.com/palebluebytes/jmap-matrix-bridge) (Rust, Apache-2.0/MIT). The closest match, with more features: JMAP push, outbound attachments, read-state sync, spaces. It retries failed sends from a durable queue. Consider it before extending this one. This bridge differs mainly in sender-only replies by default, no automatic resend, and a much smaller surface.
- [matrimail](https://github.com/moiri-gamboni/matrimail) (Go, mautrix bridgev2, AGPL-3.0). IMAP-based, one room per thread, can compose new mail from Matrix.
- [postmoogle](https://github.com/etkecc/postmoogle) (Go, AGPL-3.0). Is its own SMTP server with one room per mailbox, so it would replace part of Stalwart rather than read from it.

## Development

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo test --test e2e -- --ignored    # Docker; throwaway Stalwart v1.2.1 and Tuwunel v2.1.0

The end-to-end test removes its containers. Its mail stays between local `example.test` accounts, and the Stalwart container has no working DNS. On native Linux set `MMB_IT_BIND=0.0.0.0:0`.
