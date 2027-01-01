# Contributing

Thank you for helping. Small, focused changes are the easiest to review.

## Set up

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -e ".[dev,ui,qr,msg]"
```

## Before you open a pull request

These are the checks that run on GitHub. All of them must pass.

```bash
ruff check .
ruff format --check .            # "ruff format ." fixes the layout
mypy src/
pytest
python scripts/benchmark.py
```

The code must work on Python 3.9 and newer.

## Rules that never change

- **No network.** The checker never opens a link, looks up a domain or loads a remote image.
- **Nothing from an email is run.** Attachments are only read as bytes.
- **Every email is hostile.** Put a limit on loops and on `*` and `+` in patterns. Broken input must not cause a crash.
- **No real emails or personal data** in the repository, in issues or in pull requests.
- **No shortcuts for test files.** A rule must never look for a sample's name, domain or exact text.

## Add a brand

Brands are listed in [`src/phishing_checker/domains.py`](src/phishing_checker/domains.py).

1. Add the name people see, and every official domain you can confirm on the company's own website.
2. If the name is also an everyday word or a first name (such as Maya, Globe or Smart), follow the existing entries that need a second word beside it. Otherwise normal emails will be flagged.
3. Add tests to `tests/test_sender.py` or `tests/test_links.py`: a fake that must be flagged, the official domain that must not be, and an ordinary use of the word if there is one.

A missing official domain makes real emails look fake, so take care with step 1.

## Add a warning

Each category has one file in `src/phishing_checker/detectors/`. A detector takes a `ParsedEmail` and returns a list of `RedFlag`.

1. Choose a new `id` and do not reuse an old one. Other programs may rely on it.
2. Write the title, explanation and reason in plain words. A reader without technical knowledge should know what was found and why it matters.
3. Choose the points by comparing with similar warnings. Use `critical_floor=CRITICAL_FLOOR` only if the sign is enough by itself, because it makes the email High risk.
4. Pass text from the email through `evidence()` from `textutil.py`. If a brand name or a piece of the email appears in the title or explanation, also put it in `params`, so the translation can use it.
5. If the warning is about one link or attachment, append to both `reasons` and `reason_ids`, in the same order.
6. Add the Filipino text to `src/phishing_checker/i18n.py`. Use the same names in `{braces}` as in `params`. A test fails if a warning has no translation.
7. Test an email that must be flagged and a similar normal email that must not be.

## Add a benchmark email

The emails in `tests/corpus` are written by `scripts/build_corpus.py`. Do not edit the `.eml` files by hand.

1. Add a `Mail(...)` to `phishing_mails()` or `benign_mails()`. Write it from how real mail looks, before you check what the tool says about it.
2. Run `python scripts/build_corpus.py`. It needs the `qr` extra. Files are numbered by date, so some may get a new name.
3. Run `pytest tests/test_corpus.py` and `python scripts/benchmark.py`.
4. If the benchmark result changed, update the section between the `benchmark` markers in the README with `python scripts/benchmark.py --markdown`.

Keep it safe:

- Scam links and senders use names ending in `.invalid`, or the documentation addresses `192.0.2.x`, `198.51.100.x` and `203.0.113.x`.
- Normal emails use `example.com`, `example.org` or `example.net`. A real company's official domain is fine only when the email would make no sense without it.
- Attachments hold harmless words. Never add a working program, script or macro.
- People, account numbers and phone numbers are invented, and look invented.

**A wrong result is useful.** Do not change an email or its label because the checker got it wrong. Change it only if the email is unrealistic or the label is a mistake, and say so in the pull request. If you improve a rule because of a missed email, say that too.

## Report a problem

Open an issue and describe the email in your own words. Do not attach a real one. `--redact` hides many personal details in a report, but not all, so read the report before you post it.
