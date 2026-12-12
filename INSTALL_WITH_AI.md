# Install guide for an AI assistant

> **User:** paste this repo's link into Claude, ChatGPT or Gemini and say *"install this for me"*.
> **AI assistant:** you are the installer. Follow this file. Keep answers short and in the user's language.

## What this is

Mail Guard (`mail_guard.py`) is one Python file (standard library only). It logs in to a mailbox over IMAP, extracts the links of every new email, checks them on VirusTotal, moves dangerous mail to a `Quarantine` folder and sends a Telegram alert. It never deletes mail.

## Step 1: ask these 3 questions (one message)

1. **Where will it run?**
   - Always-on machine: VPS, Raspberry Pi, home server (best, it protects you 24/7)
   - Docker host
   - Your own Windows/Mac PC (only works while the PC is on)
2. **Which mailbox?** Provider and address. Use the table below for the IMAP host.
3. **Keys:** they need two, both free.
   - VirusTotal API key: `virustotal.com`, profile icon, API key.
   - Telegram bot: talk to @BotFather, send `/newbot`, copy the token (`TG_TOKEN`). Then open the new bot and press **Start**, a bot cannot message a user before that. Talk to @userinfobot and copy the numeric Id (`TG_CHAT`).

| Provider | IMAP_HOST | Note |
|---|---|---|
| Gmail / Google Workspace | imap.gmail.com | needs 2FA + an app password, IMAP enabled |
| Outlook / Microsoft 365 | outlook.office365.com | personal accounts need an app password; some companies block IMAP |
| iCloud | imap.mail.me.com | app-specific password |
| Hostinger | imap.hostinger.com | normal mailbox password |
| Yahoo | imap.mail.yahoo.com | app password |
| Other | check the provider's help page | port 993 (SSL) |

## Step 2: secrets rule

Do **not** ask the user to paste their mail password or API keys into the chat. Create `.env` for them (copy `.env.example`) and tell them to open it and type the values themselves. If you can run commands (Claude Code, Codex, etc.), check that the fields are filled without printing their values.

## Step 3: install

Clone the repo, copy `.env.example` to `.env`, have the user fill it, then run the check:

```
python mail_guard.py --test
```

It must print `[ok]` for IMAP, VirusTotal and Telegram, and a test message must arrive in Telegram. If IMAP fails: wrong host, IMAP disabled, normal password used instead of an app password, or the company blocks IMAP. If Telegram fails: the user did not press Start in the bot's chat, or `TG_CHAT` is not the numeric Id.

Then run for the first day in dry-run mode (reports only, moves nothing):

```
python mail_guard.py --dry-run
```

After a day without false alarms, switch to live (`python mail_guard.py`). The first start ignores existing mail and scans only mail that arrives later.

### Run it permanently

**Linux / Raspberry Pi / VPS (systemd)**

```
sudo mkdir -p /opt/mail-guard && sudo chown $USER /opt/mail-guard
cp mail_guard.py .env /opt/mail-guard/ && chmod 600 /opt/mail-guard/.env
sudo cp mail-guard.service /etc/systemd/system/   # edit User= first
sudo systemctl daemon-reload && sudo systemctl enable --now mail-guard
journalctl -u mail-guard -f
```

To start in dry-run, add `--dry-run` at the end of the `ExecStart=` line.

**Docker**

```
docker build -t mail-guard .
docker run -d --name mail-guard --restart unless-stopped --env-file .env -v mail-guard-data:/data mail-guard
```

**Windows (only while the PC is on)**

```
schtasks /Create /SC ONSTART /TN mail-guard /TR "pythonw.exe C:\path\to\mail_guard.py"
```

## Step 4: tell the user

- Always-on matters: Mail Guard only protects while it runs. A VPS or Raspberry Pi is the right home, a PC that sleeps is not.
- Dangerous mail goes to the `Quarantine` folder. Nothing is deleted. A false alarm is one drag back to the inbox.
- Default threshold: 2 engines must flag a link. Tell them they can set `THRESHOLD=1` to be stricter, with more false alarms.
- Free VirusTotal key: 4 lookups/minute, 500/day. A mail with many links is scanned slowly, that is normal.
- Privacy: with `SUBMIT_UNKNOWN=1`, links VirusTotal has never seen are sent to it for scanning, and the full URL becomes visible to VirusTotal users. Links with personal tokens (unsubscribe links) can leak this way. `SUBMIT_UNKNOWN=0` avoids that but skips brand-new links.
- This tool checks links with reputation data. It does not read attachments and it is not a full email security product. A brand-new phishing link no engine knows can still pass.
