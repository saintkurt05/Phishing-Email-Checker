# Phishing Email Checker

Checks a saved email (`.eml`) for signs of phishing and explains each one in plain language, with extra attention to scams common in the Philippines.

**[Try it online](https://check-before-you-click.streamlit.app)**. The online version sends the emails you upload to a Streamlit server, so try it with the built-in samples and do not upload anything private.

You can also run it on your own computer, as a command-line tool or a small web page. It never opens the links or attachments in the email.

![Diagram of the five steps: an email file goes through the header and authentication parser, the link and content analyzer and the risk scorer, and ends as a report in the terminal or browser.](docs/assets/pipeline.svg)

## Where red flags hide

![A made-up email pretending to be from GCash, with six numbered warning signs: spoofed sender, different reply address, failed SPF, DKIM and DMARC checks, urgent wording, a disguised link and a risky attachment.](docs/assets/anatomy-of-a-phishing-email.svg)

## What it checks

| Category | Red flags it looks for |
| --- | --- |
| Sender and headers | A company name on an address that is not theirs, lookalike sender domains, replies or bounces going to a different domain, odd details in the route the email took (`Received` lines), no sender at all |
| Authentication | SPF, DKIM and DMARC results that failed, were not set up, or are missing |
| Links | Text that shows one site but opens another, lookalike domains, bare IP addresses, web endings often used in scams, link shorteners, addresses hidden after an `@`, lookalike letters, unencrypted `http://`, links that run code |
| Wording | Urgency, threats, requests for passwords, OTPs or PINs, prizes, requests for payment, generic greetings, forms inside the email |
| Attachments | Programs and scripts, double extensions such as `waybill.pdf.exe`, web pages, compressed files, Office files with macros |

SPF, DKIM and DMARC are checks that your mail provider runs when an email arrives. SPF asks if the sending server was allowed to send for that domain. DKIM asks if the digital signature is valid. DMARC asks if those results match the sender address you see.

The lookalike check knows a list of brands, including GCash, Maya, BDO, BPI, Landbank, Metrobank, UnionBank, LBC, J&T Express, SSS and BIR. The full list is in [`domains.py`](src/phishing_checker/domains.py).

## Quickstart

You need Python 3.9 or newer.

```bash
git clone https://github.com/saintkurt05/phishing-email-checker.git
cd phishing-email-checker
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip   # older versions cannot do the last step
pip install -r requirements.txt
pip install -e .
```

### Command line

```bash
phishing-checker samples/01_gcash_verification.eml
```

`python -m phishing_checker` does the same thing.

### Web page (Streamlit)

```bash
streamlit run app.py
```

Your browser should open the page. If not, go to the local address shown in the terminal. Drop in an `.eml` file, or use the arrows to choose a sample and press **Analyze email**. You can search the samples and the open report, show only high-severity flags, and download the report as Markdown or JSON.

## Example output

From the fake GCash sample. The middle part is left out here (`...`).

```text
╭─────────────────────────────── 01_gcash_verification.eml ────────────────────────────────╮
│ HIGH RISK  ██████████████████████████████  100/100                                       │
│                                                                                          │
│ This email shows several strong signs of phishing. Do not click its links, open its      │
│ attachments or reply.                                                                    │
│                                                                                          │
│ Subject   URGENT: Your GCash account will be suspended today                             │
│ From      "GCash Support" <support@gcash-verify.invalid>                                 │
│ Reply-To  <accounts@helpdesk-reply.invalid>                                              │
│ Checks    SPF fail, DKIM none, DMARC fail                                                │
╰──────────────────────────────────────────────────────────────────────────────────────────╯

Sender & headers (+40)
  [HIGH] Sender name says GCash, but the address does not belong to GCash
    The name shown is "GCash Support", but the email really came from an address at
    gcash-verify.invalid.
    Why it matters: Anyone can type any name as the sender. Phones often show only the name,
    so scammers count on you not checking the address behind it.
    > From: GCash Support <support@gcash-verify.invalid>
  [HIGH] Sender address imitates GCash
    The part after the @ is gcash-verify.invalid. It looks related to GCash, but it is not
    on our list of domains GCash uses.
    Why it matters: Scammers register addresses that look close to a real company's, hoping
    you read them quickly.
    > Sender domain: gcash-verify.invalid
  [MEDIUM] Replies go to a different address
    If you reply, your message goes to accounts@helpdesk-reply.invalid, not to the sender
    you see.
    Why it matters: Scammers show a trusted sender but collect the replies in a mailbox they
    control. Some real companies do use a separate reply address, so weigh this with the
    other signs.
    > From: support@gcash-verify.invalid
    > Reply-To: accounts@helpdesk-reply.invalid
  [MEDIUM] A mail server gave a name that does not match its real one
    The server introduced itself as mail.gcash-verify.invalid, but its registered name is
    host7.example.net.
    Why it matters: A server can claim any name, but its registered name is harder to fake.
    A mismatch can mean someone is posing as another company's mail server.
    > from mail.gcash-verify.invalid (host7.example.net [203.0.113.7]) by mx.example.com
    with ESMTP id SAMPLE01; Thu, 5 Nov 2026 09:14:02 +0800
  [LOW] Hidden return address does not match the sender
    Undelivered mail goes back to bulk-sender.invalid, while the sender claims to be
    gcash-verify.invalid.
    Why it matters: The return address often reveals who really sent the email. Mailing
    services can cause this too, but here nothing confirms that the sender approved it.
    > From: support@gcash-verify.invalid
    > Return-Path: bounce@bulk-sender.invalid

...

Links found (altered so they cannot be clicked)
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Link                                ┃ Result                                             ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ hxxp://gcash-verify[.]invalid/login │ Shows www.gcash.com but opens                      │
│                                     │ gcash-verify.invalid; Imitates GCash; Ends in      │
│                                     │ .invalid, which is never a real public site; Not   │
│                                     │ encrypted (http)                                   │
└─────────────────────────────────────┴────────────────────────────────────────────────────┘
```

## Command-line options

```text
phishing-checker FILE [FILE ...] [--json PATH] [--markdown PATH] [--fail-on {low,medium,high}]
```

| Option | What it does |
| --- | --- |
| `--json PATH` | Saves a JSON report. Use `-` to print it instead. Several emails are saved as a list. |
| `--markdown PATH` | Saves a Markdown report. Use `-` to print it instead. |
| `--fail-on LEVEL` | Exits with code 1 if any email reaches this level (`low`, `medium` or `high`). Useful in scripts. |
| `--version` | Shows the version. |
| `--help` | Shows help. |

Only one of `--json` and `--markdown` can use `-` at a time.

| Exit code | Meaning |
| --- | --- |
| 0 | Finished. Without `--fail-on`, this is also the code for a High risk email. |
| 1 | An email reached the `--fail-on` level. |
| 2 | An email could not be read, a report could not be saved, or the command was typed incorrectly. |

Examples:

```bash
phishing-checker samples/*.eml --json report.json
phishing-checker suspicious.eml --markdown - > report.md
phishing-checker suspicious.eml --fail-on high
```

## How the score works

Each red flag adds points. Stronger signs add more: a failed DMARC check adds 18, while an unencrypted link adds 4. The same red flag counts once, even if it appears many times in the email.

| Level | Score |
| --- | --- |
| Low | 0 to 24 |
| Medium | 25 to 59 |
| High | 60 to 100 |

Each category has a limit, so one category alone can never make an email High risk.

| Category | Most points it can add |
| --- | --- |
| Sender and headers | 40 |
| Authentication | 30 |
| Links | 40 |
| Wording | 30 |
| Attachments | 40 |

The total stops at 100. The points were chosen by hand. The score is not a probability.

## How it works

```mermaid
flowchart LR
    A["Email file (.eml)"] --> B["Header and auth parser"]
    B --> C["Link and content analyzer"]
    C --> D["Risk scorer"]
    D --> E["Low, Medium or High, with reasons"]
    E --> F["Command line"]
    E --> G["Streamlit web page"]
    F --> H["JSON or Markdown report"]
    G --> H
```

Inside the code, one parser reads the email and five separate detectors look at the result:

```mermaid
flowchart TD
    CLI["cli.py"] --> AN["analyzer.py"]
    APP["app.py"] --> AN
    AN --> P["parser.py"]
    P --> S["detectors/sender.py"]
    P --> AU["detectors/authentication.py"]
    P --> L["detectors/links.py"]
    P --> C["detectors/content.py"]
    P --> AT["detectors/attachments.py"]
    S --> SC["scoring.py"]
    AU --> SC
    L --> SC
    C --> SC
    AT --> SC
    SC --> R["AnalysisReport"]
```

## Samples

| File | What it is | Expected level |
| --- | --- | --- |
| [`01_gcash_verification.eml`](samples/01_gcash_verification.eml) | Fake GCash account verification | High |
| [`02_bank_security_alert.eml`](samples/02_bank_security_alert.eml) | Fake BDO security alert | High |
| [`03_maya_promo.eml`](samples/03_maya_promo.eml) | Fake Maya cashback promo | High |
| [`04_parcel_delivery.eml`](samples/04_parcel_delivery.eml) | Fake parcel delivery notice | High |
| [`05_legitimate_newsletter.eml`](samples/05_legitimate_newsletter.eml) | Normal newsletter from a made-up shop | Low |

All five are made up. Scam links use `.invalid` names or an IP address reserved for documentation. `.invalid` is an ending set aside so that it can never be a real website. Real brand addresses appear only as link text, to show how a link can lie. The attachments contain harmless text.

The brands named in this project are often imitated by scammers. They have no connection to it.

## Save an email as `.eml`

Saving the file does not open its links or attachments.

- **Gmail (on a computer):** open the email, click the three dots beside Reply, then **Download message**.
- **Apple Mail:** select the email, then **File**, **Save As**, and choose **Raw Message Source** as the format.
- **Outlook:** menus differ by version. Look for **Download** or **Save as** in the email's three-dot menu and choose EML if offered. Classic Outlook for Windows saves `.msg` files, which this tool cannot read.

A forwarded copy will not work well, because forwarding replaces the original sender details.

## Privacy and safety

- The email is analyzed on the machine running the tool. The checker does not send it anywhere or look anything up online.
- Links are read as text and never opened. The terminal, web page and Markdown report show them altered (`hxxp://bad[.]site`) so nobody clicks them by accident. The link list in the JSON report keeps the original addresses for use by other programs, so do not open them.
- Attachments are judged by name and type and never opened.
- If you put the web page on a server, uploaded emails go to that server.
- Reports can include personal details from the email. Check them before sharing.

## Limitations

- **Low does not mean safe.** The tool follows fixed rules, so it misses scams that avoid them.
- **It can be wrong about real emails.** Some genuine marketing emails use urgent wording, link shorteners or outside mailing services.
- **Authentication results are only as trustworthy as the mail provider that wrote them.** The tool reads the topmost `Authentication-Results` line and does not repeat the checks. Someone who can edit the file can fake that line.
- **It does not scan for viruses or visit links.** It cannot tell you what an attachment does or what a website contains.
- **The brand list is short.** A fake of a company that is not on it may not be recognized. Brand names that are also ordinary words or first names, such as Maya, are only flagged next to a word like "promo" or "login".

If you are unsure, contact the company through its official app or a number you looked up yourself. Never share an OTP, PIN or password by email.

## Project structure

```text
app.py                      Streamlit web page
ui/                         Stylesheet and artwork for the web page
static/fonts/               Outfit font and its license
src/phishing_checker/
  parser.py                 Reads the .eml file
  domains.py                Known brands and lookalike checks
  detectors/                One file per category of red flag
  scoring.py                Points, limits and levels
  analyzer.py               Runs the steps in order
  report.py                 JSON and Markdown reports
  cli.py                    Command-line tool
  models.py                 Shared data structures
  textutil.py               Small text helpers
samples/                    Made-up emails and manifest.json
tests/                      pytest suite
docs/assets/                Illustrations
```

You can also use it from Python:

```python
from phishing_checker import analyze_file

report = analyze_file("samples/01_gcash_verification.eml")
print(report.level.value, report.score)
for flag in report.flags:
    print(flag.title)
```

## Run the tests

```bash
pytest
```

## License

[MIT](LICENSE). The bundled Outfit font is under the [SIL Open Font License](static/fonts/Outfit-OFL.txt).
