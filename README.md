# Phishing Email Checker

[![CI](https://github.com/saintkurt05/phishing-email-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/saintkurt05/phishing-email-checker/actions/workflows/ci.yml)
[![Python 3.9 to 3.14](https://img.shields.io/badge/python-3.9%20to%203.14-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Checks a saved email (`.eml` or Outlook `.msg`) for signs of phishing and explains each one in plain language, with extra attention to scams common in the Philippines. Reports come in English or Filipino.

**[Try it online](https://check-before-you-click.streamlit.app)**. The online version sends the emails you upload to a Streamlit server, so try it with the built-in samples and do not upload anything private.

You can also run it on your own computer, as a command-line tool or a small web page. It never opens the links or attachments in the email.

![Diagram of the five steps: an email file goes through the header and authentication parser, the link and content analyzer and the risk scorer, and ends as a report in the terminal or browser.](docs/assets/pipeline.svg)

## Where red flags hide

![A made-up email pretending to be from GCash, with six numbered warning signs: spoofed sender, different reply address, failed SPF, DKIM and DMARC checks, urgent wording, a disguised link and a risky attachment.](docs/assets/anatomy-of-a-phishing-email.svg)

## What it checks

| Category | Red flags it looks for |
| --- | --- |
| Sender and headers | A company name on an address that is not theirs, a company name on a free mailbox such as Gmail, lookalike sender domains, replies or bounces going to a different domain, odd details in the route the email took (`Received` lines), no sender at all |
| Authentication | SPF, DKIM and DMARC results that failed, were not set up, or are missing, a signature that belongs to someone else, results that look forged |
| Links | Text that shows one site but opens another, lookalike domains, bare IP addresses, web endings often used in scams, link shorteners, addresses hidden after an `@`, lookalike letters, unencrypted `http://`, links that run code, links hidden in QR codes (quishing), free form and page hosts used to ask for private details |
| Wording | Urgency, threats, requests for passwords, OTPs or PINs, prizes, requests for payment, generic greetings, forms inside the email. English, Tagalog and Taglish are covered |
| Attachments | Programs and scripts, double extensions such as `waybill.pdf.exe`, web pages, compressed files, Office files with macros, files whose content does not match their name, web pages that build a hidden file (HTML smuggling) |

SPF, DKIM and DMARC are checks that your mail provider runs when an email arrives. SPF asks if the sending server was allowed to send for that domain. DKIM asks if the digital signature is valid. DMARC asks if those results match the sender address you see.

Forwarding can break these checks. Some mail servers record what they saw before forwarding, in a chain called ARC. The checker ignores the broken checks only if your own mail provider accepted the chain and every server in it is a large, well-known provider or your own. If a forwarder is unknown, the warnings stay but count less. If the sender also claims to be a known brand, they count in full.

To see what an attachment really is, the checker reads its first bytes. A file named `receipt.pdf` that starts like a Windows program is flagged. Nothing is run.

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

`requirements.txt` covers the command line, the web page and QR codes. You can also choose the parts yourself:

| Command | What you get |
| --- | --- |
| `pip install -e .` | The command line only |
| `pip install -e ".[ui]"` | Adds the web page |
| `pip install -e ".[qr]"` | Adds reading QR codes in images |
| `pip install -e ".[msg]"` | Adds reading Outlook `.msg` files |
| `pip install -e ".[ui,qr,msg]"` | Everything |

The `msg` extra uses [extract-msg](https://pypi.org/project/extract-msg/), which has a GPL license. It is optional and is not part of this project. Without the `qr` extra, QR codes are skipped.

### Command line

```bash
phishing-checker samples/01_gcash_verification.eml
```

`python -m phishing_checker` does the same thing.

### Web page (Streamlit)

```bash
streamlit run app.py
```

Your browser should open the page. If not, go to the local address shown in the terminal. Drop in an `.eml` file (or a `.msg` file, if you installed that extra), or use the arrows to choose a sample and press **Analyze email**. You can search the samples and the open report, show only high-severity flags, and download the report as Markdown or JSON. You can switch the page to Filipino, and hide personal details in the downloads.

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

A sign that is enough by itself is marked `CRITICAL`. This is part of the fake parcel sample:

```text
  [CRITICAL] An attachment can run a program on your device
    This sign alone is enough for a High result.
    The attached file is a program or script, not a document.
    Why it matters: Opening it can install software that steals passwords or locks your
    files. Real companies do not email programs to customers.
    > waybill.pdf.exe

Attachments
┏━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ File            ┃ Result                                               ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ waybill.pdf.exe │ Name disguises the real file type; Can run a program │
└─────────────────┴──────────────────────────────────────────────────────┘
```

## Command-line options

```text
phishing-checker FILE [FILE ...] [--json PATH] [--markdown PATH] [--lang {en,tl}] [--redact] [--fail-on {low,medium,high}]
```

| Option | What it does |
| --- | --- |
| `-` in place of a file | Reads one raw email from standard input. |
| `--json PATH` | Saves a JSON report. Use `-` to print it instead. Several emails are saved as a list. |
| `--markdown PATH` | Saves a Markdown report. Use `-` to print it instead. |
| `--lang {en,tl}` | Language of the report: English (the default) or Filipino. In JSON, fixed values such as `"level": "High"` stay in English. |
| `--redact` | Hides email addresses, names, phone numbers and long numbers in every report. Read the report before you share it, because this can miss some. |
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
phishing-checker suspicious.eml --lang tl
phishing-checker suspicious.eml --redact --markdown report.md
cat suspicious.eml | phishing-checker -
```

## How the score works

Each red flag adds points. Stronger signs add more: a failed DMARC check adds 18, while an unencrypted link adds 4. The same red flag counts once, even if it appears many times in the email.

| Level | Score |
| --- | --- |
| Low | 0 to 24 |
| Medium | 25 to 59 |
| High | 60 to 100 |

Each category has a limit, so a pile of small signs of one kind cannot make an email High risk.

| Category | Most points it can add |
| --- | --- |
| Sender and headers | 40 |
| Authentication | 30 |
| Links | 40 |
| Wording | 30 |
| Attachments | 40 |

The total stops at 100. The points were chosen by hand. The score is not a probability.

### Critical signs

Some signs are enough by themselves. Any one of them lifts the score to at least 60, which is High:

- an attachment that is a program or script, whatever its name says
- an Office file with macros
- an attached web page that builds a hidden file (HTML smuggling)
- a form inside the email that asks for a password, PIN, code or card number
- a link that runs code

## Accuracy and benchmark

`python scripts/benchmark.py` runs the checker on a set of labelled emails in [`tests/corpus`](tests/corpus) and on the five samples. "Recall" is the share of phishing emails that were flagged. "Precision" is the share of flagged emails that really were phishing.

<!-- benchmark:start -->
49 made-up emails: 27 phishing and 22 normal. Medium or High counts as flagged.

| Measure | Result | Without help from `.invalid` |
| --- | --- | --- |
| Phishing flagged (TP) | 22 | 22 |
| Phishing missed (FN) | 5 | 5 |
| Normal email flagged by mistake (FP) | 3 | 3 |
| Normal email left alone (TN) | 19 | 19 |
| Precision | 88.0% | 88.0% |
| Recall | 81.5% | 81.5% |
| F1 | 84.6% | 84.6% |
| Phishing rated High | 18 of 27 | 17 of 27 |
| Normal email rated High | 0 of 22 | 0 of 22 |

<details>
<summary>Results per category, and every wrong result</summary>

| Kind | Category | Emails | Correct | Rated High |
| --- | --- | --- | --- | --- |
| Phishing | business email compromise | 4 | 2 | 2 |
| Phishing | credential form | 1 | 1 | 1 |
| Phishing | disguised attachment | 3 | 3 | 3 |
| Phishing | form host lure | 2 | 2 | 0 |
| Phishing | free mailbox brand | 1 | 1 | 0 |
| Phishing | html smuggling | 1 | 1 | 1 |
| Phishing | lookalike link | 1 | 1 | 0 |
| Phishing | ordinary lure | 3 | 0 | 0 |
| Phishing | philippine brand | 6 | 6 | 6 |
| Phishing | quishing | 1 | 1 | 1 |
| Phishing | showcase sample | 4 | 4 | 4 |
| Normal | account notice | 3 | 3 | 0 |
| Normal | business | 3 | 2 | 0 |
| Normal | calendar | 1 | 1 | 0 |
| Normal | event | 1 | 1 | 0 |
| Normal | filipino | 3 | 3 | 0 |
| Normal | form host | 1 | 1 | 0 |
| Normal | forwarded | 1 | 1 | 0 |
| Normal | mailing list | 1 | 0 | 0 |
| Normal | marketing | 2 | 1 | 0 |
| Normal | newsletter | 1 | 1 | 0 |
| Normal | personal | 1 | 1 | 0 |
| Normal | receipt | 1 | 1 | 0 |
| Normal | security advisory | 2 | 2 | 0 |
| Normal | showcase sample | 1 | 1 | 0 |

| Wrong result | Email | Score |
| --- | --- | --- |
| False alarm | Sales report saved as a web page | 25 (Medium) |
| False alarm | Voucher from a small shop without its own signature | 33 (Medium) |
| Missed | Supplier asks to change the bank account | 0 (Low) |
| Missed | Boss asks for gift cards | 0 (Low) |
| False alarm | Question on a programming mailing list | 50 (Medium) |
| Missed | Missed voicemail | 8 (Low) |
| Missed | Shared document | 8 (Low) |
| Missed | Work from home offer | 0 (Low) |

</details>
<!-- benchmark:end -->

For comparison, the first version of this tool scored 82.6% precision, 70.4% recall and 76.0% F1 on the same emails.

Please read these numbers with care:

- **This is not real-world accuracy.** The set is small, and the emails were made up by this project. Real scams are more varied.
- **It is not a blind test.** The emails were written before the new rules were checked against them, and none was changed afterwards. On the first full run, version 2 had 87.5% precision and 77.8% recall. One missed email (a "mailbox full" form) then led to a general rule about filling in passwords, which gave the numbers above.
- **Scam links in the set end in `.invalid`** so that they can never work. The checker treats that ending as suspicious. The last column shows the result without that help.

What it still gets wrong in this set:

- **Missed:** plain requests with no link or file, such as buying gift cards or changing a bank account, a job offer that moves to a chat app, and very short "open this" emails.
- **False alarms:** a sales report saved as a web page, a shop voucher signed only by its mailing service, and a mailing list message whose signature broke on the way. The last one is on purpose. Mailing list headers are easy to fake, so they do not lower the score.

## How it works

```mermaid
flowchart LR
    A["Email file (.eml or .msg)"] --> B["Header and auth parser"]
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
    SC --> T["i18n.py: language"]
    T --> RD["report.py: redaction, if asked"]
    RD --> R["AnalysisReport"]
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
- **Outlook:** menus differ by version. Look for **Download** or **Save as** in the email's three-dot menu and choose EML if offered. Classic Outlook for Windows saves `.msg` files. The checker can read those after `pip install -e ".[msg]"`.

A forwarded copy will not work well, because forwarding replaces the original sender details.

## Privacy and safety

- The email is analyzed on the machine running the tool. The checker does not send it anywhere or look anything up online.
- Links are read as text and never opened. The terminal, web page and Markdown report show them altered (`hxxp://bad[.]site`) so nobody clicks them by accident. The link list in the JSON report keeps the original addresses for use by other programs, so do not open them.
- Attachments are never run. The checker looks at the name, the type, the first bytes, and the source code of attached web pages. With the `qr` extra, it also looks for QR codes in images.
- If you put the web page on a server, uploaded emails go to that server.
- Reports can include personal details from the email. `--redact` hides many of them, but not all. It misses names that appear only in the message text, street addresses, and tracking codes that stand for a person. Read a report before you share it.

## Limitations

- **Low does not mean safe.** The tool follows fixed rules, so it misses scams that avoid them.
- **It can be wrong about real emails.** Some genuine marketing emails use urgent wording, link shorteners or outside mailing services.
- **Authentication results are only as trustworthy as the mail provider that wrote them.** The tool reads the topmost `Authentication-Results` line and does not repeat the checks. Someone who can edit the file can fake that line.
- **ARC results have the same limit.** Anyone can build a forwarding chain that looks valid, so only chains from a few large providers, or from the server that received the email, are trusted fully. Mail from smaller forwarders can still get warnings it does not deserve.
- **It does not scan for viruses or visit links.** It cannot tell you what an attachment does or what a website contains.
- **Some tricks are not detected.** These include QR codes drawn with SVG, HTML tables or text characters, macros inside old `.doc` and `.xls` files, and attached pages that only write a hidden page onto the screen. PDFs are not read inside, so links in them are not checked.
- **Plain requests can slip through.** A message that just asks for money, with no link or file, often gets a Low result.
- **The brand list is short.** A fake of a company that is not on it may not be recognized. Brand names that are also ordinary words or first names, such as Maya, are only flagged next to a word like "promo" or "login".

If you are unsure, contact the company through its official app or a number you looked up yourself. Never share an OTP, PIN or password by email.

## Project structure

```text
app.py                      Streamlit web page
ui/                         Stylesheet and artwork for the web page
static/fonts/               Outfit font and its license
src/phishing_checker/
  parser.py                 Reads .eml and .msg files, and QR codes in images
  domains.py                Known brands and lookalike checks
  detectors/                One file per category of red flag
  scoring.py                Points, limits and levels
  analyzer.py               Runs the steps in order
  i18n.py                   Filipino text for every warning
  report.py                 JSON and Markdown reports, and hiding personal details
  ui_strings.py             Labels for the web page and the command line
  cli.py                    Command-line tool
  models.py                 Shared data structures
  textutil.py               Small text helpers
samples/                    Made-up emails and manifest.json
scripts/benchmark.py        Measures the checker on the labelled emails
scripts/build_corpus.py     Rebuilds the labelled emails
tests/                      pytest suite
tests/corpus/               Labelled, made-up emails for the benchmark
.github/workflows/ci.yml    Checks that run on every change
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
pip install -e ".[dev,ui,qr,msg]"
pytest
python scripts/benchmark.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a brand, a warning or a test email.

## License

[MIT](LICENSE). The bundled Outfit font is under the [SIL Open Font License](static/fonts/Outfit-OFL.txt).
