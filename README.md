# Mail Guard

Phishing mail works because one click is enough. Mail Guard checks the links in every new email on VirusTotal before you get the chance to click. If a link is bad, the mail moves to a Quarantine folder and you get a Telegram message.

It is one Python file with no dependencies. It works with any IMAP mailbox: Gmail, Outlook, iCloud, Yahoo, your own domain.

![What happens to a new email](docs/flow.svg)

## What you get

When something is wrong, Telegram tells you who sent it, what the subject was and which link tripped the alarm. The link is written as `hxxps://...[.]...` so a stray tap does nothing.

![Example alert](docs/alert.svg)

Mail is never deleted. If Mail Guard gets it wrong, drag the mail back to the inbox.

## Also: Link Guard for Windows

Hover over any link on your PC and see if VirusTotal flags it, right next to your cursor. It lives in the system tray and uses almost no CPU. Download `LinkGuard.exe` from [Releases](https://github.com/lordinek/mail-guard/releases) and paste your free VirusTotal key. More in [desktop/](desktop/).

<img src="docs/link-guard-window.png" alt="Link Guard window" width="320"> <img src="docs/link-guard-verdicts.png" alt="Safe, suspicious and dangerous verdicts" width="320">

## Install it with an AI

Paste this repo's link into Claude, ChatGPT or Gemini and say:

> Install this for me. Follow INSTALL_WITH_AI.md.

It asks three things: where Mail Guard will run (a VPS, a Raspberry Pi, Docker, or just your PC), which mailbox, and your keys (VirusTotal and a Telegram bot). Then it hands you the exact commands. Your passwords go into a `.env` file on your machine, not into the chat.

For Mail Guard to protect you around the clock, it has to run on a machine that stays on. A small VPS or a Raspberry Pi is enough.

## Install it yourself

```
git clone https://github.com/lordinek/mail-guard
cd mail-guard
cp .env.example .env             # fill in mailbox, VirusTotal key, Telegram bot
python mail_guard.py --test      # checks all three logins
python mail_guard.py --dry-run   # first day: reports only, moves nothing
python mail_guard.py             # live
```

systemd, Docker and Windows setups are in [INSTALL_WITH_AI.md](INSTALL_WITH_AI.md).

## Settings

All in `.env`, see `.env.example`.

| Setting | Default | Meaning |
|---|---|---|
| `THRESHOLD` | 2 | How many VirusTotal engines must call a link malicious. 1 is stricter and gives more false alarms. |
| `SUBMIT_UNKNOWN` | 1 | Send links VirusTotal has never seen in for scanning. See the note below. |
| `QUARANTINE_FOLDER` | Quarantine | Folder that receives dangerous mail. |
| `POLL_SECONDS` | 60 | How often the inbox is checked. |

## Limits worth knowing

- A free VirusTotal key allows 4 lookups a minute and 500 a day. A mail with many links takes a while to scan.
- With `SUBMIT_UNKNOWN=1`, a link VirusTotal has not seen is sent to it, and its full URL becomes visible to VirusTotal users. A link with a personal token in it, such as an unsubscribe link, can be exposed this way. Set it to `0` to avoid that. Brand-new phishing links are then not scanned.
- It judges links by reputation. A phishing link that no engine knows yet can get through, and attachments are not opened.
- On first start it ignores mail already in the inbox and scans only what arrives afterwards.

## Contact

iletisim@lordinek.com

## License

MIT
