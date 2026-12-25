# Sample emails

Five made-up emails for trying the checker. None of them was ever sent.

| File | What it imitates | Expected risk |
| --- | --- | --- |
| `01_gcash_verification.eml` | Fake GCash account verification | High |
| `02_bank_security_alert.eml` | Fake BDO security alert | High |
| `03_maya_promo.eml` | Fake Maya cashback promo | High |
| `04_parcel_delivery.eml` | Fake LBC parcel notice with a small fee | High |
| `05_legitimate_newsletter.eml` | Normal newsletter from a fictional shop | Low |

`manifest.json` lists each sample's title, expected risk level, and the red flags it was built to show.

## Safety

- Every link and email address uses a reserved name (`.invalid` or `example.com`, `.org`, `.net`) that cannot lead to a scam site.
- IP addresses come from ranges set aside for documentation.
- Attachments are harmless text. `waybill.pdf.exe` only has the name of a program, not the contents of one.
- Real brand addresses appear only as visible link text, to show how a link can lie about where it goes.
- The brands named here have no connection to this project. They are named because scammers often imitate them.

Each file has an `X-Synthetic-Sample: yes` header. `tests/test_samples.py` checks these rules.
