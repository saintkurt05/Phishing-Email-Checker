"""Headings, labels and buttons of the web page, the terminal and the Markdown report.

The sentences about an email (flags, reasons, summary, advice) are in i18n.py. Both tables here
must have the same keys and the same {placeholders}.
"""

from __future__ import annotations

from typing import Dict

_EN: Dict[str, str] = {
    # Shared by the web page, the terminal and Markdown
    "risk": "{level} risk",
    "critical": "Critical",
    "critical_warning": "Critical warning",
    "critical_note": "This sign alone is enough for a High result.",
    "why_it_matters": "Why it matters",
    "no_flags": "No red flags found",
    "qr_found_in": "Found inside QR code image",
    "qr_short": "From a QR code",
    "real_type": "What the file really is",
    "not_reported": "not reported",
    "nothing_suspicious": "Nothing suspicious found",
    "nothing_risky": "No risky file type found",
    "links_found": "Links found",
    "links_altered": "Addresses are altered so they cannot be clicked.",
    "attachments": "Attachments",
    "subject": "Subject",
    "from": "From",
    "reply_to": "Reply-To",
    "date": "Date",
    "size_bytes": "{size} bytes",
    "redacted_note": (
        "Personal details were hidden automatically. Some may remain, so read this report "
        "before you share it."
    ),
    # Real file types, by AttachmentInfo.detected_type
    "type_exe": "Windows program",
    "type_elf": "Linux program",
    "type_macho": "Mac program",
    "type_lnk": "Windows shortcut",
    "type_iso": "Disk image",
    "type_script": "Script (runs commands)",
    "type_html": "Web page",
    "type_svg": "SVG drawing (can contain code)",
    "type_pdf": "PDF document",
    "type_png": "PNG image",
    "type_jpg": "JPEG image",
    "type_gif": "GIF image",
    "type_webp": "WebP image",
    "type_zip": "ZIP compressed file",
    "type_ooxml": "Office document",
    "type_ole": "Older Office or Outlook file",
    "type_rar": "RAR compressed file",
    "type_7z": "7z compressed file",
    "type_gz": "GZ compressed file",
    # Terminal and Markdown
    "report_title": "Phishing check report",
    "risk_line": "Risk: {level} ({score}/100)",
    "file": "File",
    "checks": "Checks",
    "identity_checks": "Identity checks",
    "score_by_category": "Score by category",
    "category": "Category",
    "points": "Points",
    "red_flags": "Red flags",
    "link": "Link",
    "result": "Result",
    "links_table": "Links found (altered so they cannot be clicked)",
    "disclaimer": "Automated check. A low score does not prove that an email is safe.",
    "could_not_read": "Could not read {name}: {reason}",
    "could_not_write": "Could not write {name}: {reason}",
    "saved_to": "Report saved to {name}",
    "stdin_empty": ("no email came in. Send one with: cat message.eml | phishing-checker -"),
    "stdin_waiting": "Paste the raw email, then press Ctrl+D (Windows: Ctrl+Z, then Enter).",
    # Web page: toolbar, menu and top of the page
    "redact_toggle": "Redact personal details before export",
    "redact_help": (
        "Hides email addresses, names, phone numbers and long numbers in the files you download. "
        "It can miss some, so read the file before you share it."
    ),
    "nav_checker": "Checker",
    "nav_samples": "Samples",
    "nav_how": "How it works",
    "nav_report": "My report",
    "search_label": "Search samples, headers and domains",
    "search_placeholder": "SEARCH",
    "menu": "Menu",
    "menu_title": "How do I get an .eml file?",
    "menu_steps": (
        "- **Gmail on a computer:** open the email, click the three dots, then "
        "**Download message**.\n"
        "- **Apple Mail:** select the email, then **File**, **Save As**, and choose "
        "**Raw Message Source**.\n"
        "- **Outlook:** look for **Download** or **Save as** in the email's menu and "
        "choose the EML format if it is offered."
    ),
    "menu_msg": "Outlook .msg files work here too.",
    "menu_safe": "Saving the file does not open its links or attachments.",
    "close_report": "Close report",
    "close_the_report": "Close the report",
    "tag_title": "Got a strange email?",
    "tag_drop": "Drop the .eml file",
    "upload_button": "Upload .eml file",
    "upload_button_msg": "Upload .eml or .msg",
    "upload_hint": "Or drag it here. 25 MB at most.",
    "upload_warning": "Do not upload emails with private information.",
    "upload_server": "Files are sent to the server running this app.",
    "hero_title_1": "Check before",
    "hero_title_2": "you click",
    "hero_text": (
        "Get a risk level, the warning signs in plain words, and what to do next. "
        "Links and attachments are never opened."
    ),
    "hero_try": "Try a sample",
    # Web page: samples
    "no_sample_match": "No sample matches your search.",
    "show_all_samples": "Show all samples",
    "show_sample": "Show {title}",
    "previous_sample": "Previous sample",
    "next_sample": "Next sample",
    "inspect": "Inspect",
    "risk_filter": "Risk filter",
    "export": "Export",
    "filter_all": "All flags",
    "filter_high": "High severity",
    "export_both": "Both formats",
    "analyze": "Analyze email",
    "risk_score": "Risk score",
    "flagged_links": "Flagged links",
    "x_of_y": "{x} of {y}",
    "x_risky": "{x} risky",
    "risk_of_100": "{level} risk, {score} of 100",
    "auth_short_pass": "Pass",
    "auth_short_fail": "Fail",
    "auth_short_softfail": "Soft fail",
    "auth_short_none": "None",
    "auth_short_missing": "No data",
    "auth_short_unclear": "Unclear",
    # Web page: report
    "sample_report": "Sample report",
    "your_report": "Your report",
    "out_of_100": "out of 100",
    "meter_label": "Risk score {score} out of 100, {level} risk",
    "not_given": "Not given",
    "what_to_do": "What to do now",
    "flags_found_one": "1 red flag found",
    "flags_found": "{count} red flags found",
    "nothing_matched": "Nothing in this email matched our warning signs.",
    "hiding_flags": "Your search or risk filter is hiding {hidden} of {total} red flags.",
    "show_all_flags": "Show all red flags",
    "severity": "{level} severity",
    "what_we_saw": "What we saw",
    "why_and_what": "Why it matters and what we saw",
    "score_source": "Where the score comes from",
    "score_limits": "Each category has a limit, and the total stops at 100.",
    "score_critical": (
        "Each category has a limit, and the total stops at 100. A critical warning lifts the "
        "total to at least {floor}."
    ),
    "look_inside": "Look inside the email safely",
    "part_of_email": "Part of the email",
    "section_headers": "Headers",
    "section_links": "Links",
    "section_authentication": "Authentication",
    "section_attachments": "Attachments",
    "section_message": "Message",
    "no_header_match": "No headers match your search.",
    "no_sender_details": "No sender details were found.",
    "no_auth_record": ("The file has no record of these checks, so we cannot confirm who sent it."),
    "auth_caption": (
        "A pass shows which domain sent the email. It does not prove the sender is honest."
    ),
    "ask_spf": "Was it sent from a server this domain allows?",
    "ask_dkim": "Does it carry a valid signature from a domain?",
    "ask_dmarc": "Does the visible sender address match those checks?",
    "auth_pass": "Passed",
    "auth_fail": "Failed",
    "auth_softfail": "Probably failed",
    "auth_none": "Not set up",
    "auth_missing": "Not reported",
    "auth_unclear": "Unclear ({verdict})",
    "no_links": "No links found.",
    "links_count_one": "1 link found, {suspicious} suspicious.",
    "links_count": "{count} links found, {suspicious} suspicious.",
    "links_defanged": "Addresses are altered (hxxp, [.]) so nobody can open them by accident.",
    "search_hiding": "Your search is hiding {count} of them.",
    "first_suspicious": "Showing the first {count}, suspicious ones first.",
    "first_items": "Showing the first {count}.",
    "suspicious": "Suspicious",
    "risky": "Risky",
    "no_issue": "No issue found",
    "goes_to": "Goes to",
    "text_shown": "Text shown in the email",
    "no_attachments": "No attachments found.",
    "attachments_listed": "Attachments are listed only. This app never opens them.",
    "unknown_type": "unknown type",
    "no_text": "This email has no readable text.",
    "text_only": ("Plain text only. Images, formatting and working links are left out for safety."),
    "text_cut": "Only the first {count} characters are shown.",
    "save_report": "Save the report",
    "download_md": "Download as Markdown",
    "download_json": "Download as JSON",
    "always_all_flags": (
        "The saved report always includes every red flag, even when a filter is on."
    ),
    "redact_on": (
        "Redaction is on. Personal details we recognize are hidden in the saved report. It can "
        "miss some, so read it before you share it. This page still shows the full email."
    ),
    "redact_off": (
        "The saved report can include names and addresses from the email. To hide them, turn on "
        "redaction at the top of the page."
    ),
    # Web page: problems
    "file_empty": "This file is empty. Save the email again and try once more.",
    "file_unreadable": (
        "We could not read this file. Save the email again as .eml and try once more."
    ),
    "file_not_email": (
        "This does not look like an email file. Please choose a file saved as .eml."
    ),
    "file_msg": (
        "Outlook .msg files cannot be read here. Save the email as .eml and try once more."
    ),
    # Web page: how it works
    "how_1_title": "Save the email",
    "how_1_text": (
        "Download the suspicious message as an .eml file. The menu at the top shows how."
    ),
    "how_2_title": "Drop it here",
    "how_2_text": (
        "The sender, identity checks, links, wording and attachments are read as text. "
        "Nothing is opened."
    ),
    "how_3_title": "Read the reasons",
    "how_3_text": "Each red flag is explained in plain words, with what to do next.",
    "how_privacy": (
        "Your file is processed on the machine running this app. The app does not save it or send "
        "it to any other service. Samples are made up and contain no working scam links."
    ),
}

_TL: Dict[str, str] = {
    "risk": "{level} ang risk",
    "critical": "Kritikal",
    "critical_warning": "Kritikal na babala",
    "critical_note": "Sapat na ang senyales na ito para maging Mataas ang resulta.",
    "why_it_matters": "Bakit ito mahalaga",
    "no_flags": "Walang nakitang red flag",
    "qr_found_in": "Nakita sa loob ng larawan ng QR code",
    "qr_short": "Galing sa QR code",
    "real_type": "Ang totoong uri ng file",
    "not_reported": "walang ulat",
    "nothing_suspicious": "Walang nakitang kahina-hinala",
    "nothing_risky": "Walang nakitang delikadong uri ng file",
    "links_found": "Mga link na nakita",
    "links_altered": "Binago ang mga address para hindi ma-click.",
    "attachments": "Mga attachment",
    "subject": "Subject",
    "from": "Mula kay",
    "reply_to": "Reply-To",
    "date": "Petsa",
    "size_bytes": "{size} bytes",
    "redacted_note": (
        "Awtomatikong itinago ang mga personal na detalye. Maaaring may natira pa, kaya basahin "
        "muna ang report bago ito ibahagi."
    ),
    "type_exe": "Program para sa Windows",
    "type_elf": "Program para sa Linux",
    "type_macho": "Program para sa Mac",
    "type_lnk": "Shortcut ng Windows",
    "type_iso": "Disk image",
    "type_script": "Script (nagpapatakbo ng mga utos)",
    "type_html": "Web page",
    "type_svg": "SVG na drawing (puwedeng may code)",
    "type_pdf": "PDF na dokumento",
    "type_png": "PNG na larawan",
    "type_jpg": "JPEG na larawan",
    "type_gif": "GIF na larawan",
    "type_webp": "WebP na larawan",
    "type_zip": "Naka-compress na ZIP file",
    "type_ooxml": "Dokumento ng Office",
    "type_ole": "Lumang Office o Outlook file",
    "type_rar": "Naka-compress na RAR file",
    "type_7z": "Naka-compress na 7z file",
    "type_gz": "Naka-compress na GZ file",
    "report_title": "Report ng phishing check",
    "risk_line": "Risk: {level} ({score}/100)",
    "file": "File",
    "checks": "Mga check",
    "identity_checks": "Pagsusuri sa nagpadala",
    "score_by_category": "Score bawat kategorya",
    "category": "Kategorya",
    "points": "Puntos",
    "red_flags": "Mga red flag",
    "link": "Link",
    "result": "Resulta",
    "links_table": "Mga link na nakita (binago para hindi ma-click)",
    "disclaimer": (
        "Awtomatikong pagsusuri ito. Hindi patunay ang mababang score na ligtas ang isang email."
    ),
    "could_not_read": "Hindi mabasa ang {name}: {reason}",
    "could_not_write": "Hindi ma-save ang {name}: {reason}",
    "saved_to": "Na-save ang report sa {name}",
    "stdin_empty": (
        "walang pumasok na email. Magpadala gamit ang: cat message.eml | phishing-checker -"
    ),
    "stdin_waiting": (
        "I-paste ang raw na email, saka pindutin ang Ctrl+D (sa Windows: Ctrl+Z, saka Enter)."
    ),
    "redact_toggle": "Itago ang personal na detalye bago i-export",
    "redact_help": (
        "Itinatago ang mga email address, pangalan, phone number at mahahabang numero sa mga "
        "file na ida-download mo. Maaaring may makalusot, kaya basahin muna ang file bago ito "
        "ibahagi."
    ),
    "nav_checker": "Checker",
    "nav_samples": "Mga sample",
    "nav_how": "Paano gamitin",
    "nav_report": "Report ko",
    "search_label": "Maghanap sa mga sample, header at domain",
    "search_placeholder": "MAGHANAP",
    "menu": "Menu",
    "menu_title": "Paano kumuha ng .eml file?",
    "menu_steps": (
        "- **Gmail sa computer:** buksan ang email, i-click ang tatlong tuldok, saka piliin ang "
        "**Download message**.\n"
        "- **Apple Mail:** piliin ang email, pumunta sa **File**, **Save As**, saka piliin ang "
        "**Raw Message Source**.\n"
        "- **Outlook:** hanapin ang **Download** o **Save as** sa menu ng email at piliin ang "
        "EML format kung mayroon."
    ),
    "menu_msg": "Puwede rin dito ang mga .msg file ng Outlook.",
    "menu_safe": "Hindi nabubuksan ang mga link o attachment kapag sine-save ang file.",
    "close_report": "Isara ang report",
    "close_the_report": "Isara ang report",
    "tag_title": "May kakaibang email?",
    "tag_drop": "Ilagay ang .eml file",
    "upload_button": "Mag-upload ng .eml",
    "upload_button_msg": "Mag-upload ng .eml o .msg",
    "upload_hint": "O i-drag ito rito. Hanggang 25 MB.",
    "upload_warning": "Huwag mag-upload ng email na may pribadong impormasyon.",
    "upload_server": "Ipinapadala ang mga file sa server na nagpapatakbo ng app na ito.",
    "hero_title_1": "Suriin muna",
    "hero_title_2": "bago i-click",
    "hero_text": (
        "Alamin kung gaano kadelikado ang email, ano ang mga babala at ano ang dapat gawin. "
        "Hindi kailanman binubuksan ang mga link at attachment."
    ),
    "hero_try": "Subukan ang sample",
    "no_sample_match": "Walang sample na tugma sa hinahanap mo.",
    "show_all_samples": "Ipakita lahat ng sample",
    "show_sample": "Ipakita ang {title}",
    "previous_sample": "Nakaraang sample",
    "next_sample": "Susunod na sample",
    "inspect": "Tingnan",
    "risk_filter": "Salain",
    "export": "I-export",
    "filter_all": "Lahat ng flag",
    "filter_high": "Malubha lang",
    "export_both": "Parehong format",
    "analyze": "Suriin ang email",
    "risk_score": "Risk score",
    "flagged_links": "Link na may flag",
    "x_of_y": "{x} sa {y}",
    "x_risky": "{x} delikado",
    "risk_of_100": "{level} ang risk, {score} sa 100",
    "auth_short_pass": "Pasado",
    "auth_short_fail": "Bagsak",
    "auth_short_softfail": "Alanganin",
    "auth_short_none": "Wala",
    "auth_short_missing": "Walang data",
    "auth_short_unclear": "Malabo",
    "sample_report": "Report ng sample",
    "your_report": "Ang report mo",
    "out_of_100": "sa 100",
    "meter_label": "Risk score na {score} sa 100, {level} ang risk",
    "not_given": "Hindi nakasaad",
    "what_to_do": "Ano ang gagawin ngayon",
    "flags_found_one": "1 red flag ang nakita",
    "flags_found": "{count} red flag ang nakita",
    "nothing_matched": "Walang bahagi ng email na tugma sa aming mga babala.",
    "hiding_flags": ("Itinatago ng search o filter mo ang {hidden} sa {total} red flag."),
    "show_all_flags": "Ipakita lahat ng red flag",
    "severity": "Antas: {level}",
    "what_we_saw": "Ang nakita namin",
    "why_and_what": "Bakit ito mahalaga at ano ang nakita namin",
    "score_source": "Saan galing ang score",
    "score_limits": "May hangganan ang bawat kategorya, at hanggang 100 lang ang kabuuan.",
    "score_critical": (
        "May hangganan ang bawat kategorya, at hanggang 100 lang ang kabuuan. Kapag may kritikal "
        "na babala, hindi bababa sa {floor} ang kabuuan."
    ),
    "look_inside": "Silipin nang ligtas ang loob ng email",
    "part_of_email": "Bahagi ng email",
    "section_headers": "Mga header",
    "section_links": "Mga link",
    "section_authentication": "Authentication",
    "section_attachments": "Mga attachment",
    "section_message": "Mensahe",
    "no_header_match": "Walang header na tugma sa hinahanap mo.",
    "no_sender_details": "Walang nakitang detalye ng nagpadala.",
    "no_auth_record": (
        "Walang tala ng mga check na ito sa file, kaya hindi namin makumpirma kung sino ang "
        "nagpadala."
    ),
    "auth_caption": (
        "Ipinapakita ng pasado kung aling domain ang nagpadala ng email. Hindi nito pinatutunayan "
        "na tapat ang nagpadala."
    ),
    "ask_spf": "Galing ba ito sa server na pinapayagan ng domain?",
    "ask_dkim": "May valid ba itong pirma mula sa isang domain?",
    "ask_dmarc": "Tugma ba sa mga check na iyon ang nakikitang address ng nagpadala?",
    "auth_pass": "Pasado",
    "auth_fail": "Bagsak",
    "auth_softfail": "Malamang na bagsak",
    "auth_none": "Hindi naka-set up",
    "auth_missing": "Walang ulat",
    "auth_unclear": "Hindi malinaw ({verdict})",
    "no_links": "Walang nakitang link.",
    "links_count_one": "1 link ang nakita, {suspicious} ang kahina-hinala.",
    "links_count": "{count} link ang nakita, {suspicious} ang kahina-hinala.",
    "links_defanged": (
        "Binago ang mga address (hxxp, [.]) para walang makapagbukas nito nang hindi sinasadya."
    ),
    "search_hiding": "Itinatago ng search mo ang {count} sa mga ito.",
    "first_suspicious": "Ipinapakita ang unang {count}, nauuna ang mga kahina-hinala.",
    "first_items": "Ipinapakita ang unang {count}.",
    "suspicious": "Kahina-hinala",
    "risky": "Delikado",
    "no_issue": "Walang nakitang problema",
    "goes_to": "Papunta sa",
    "text_shown": "Nakasulat sa email",
    "no_attachments": "Walang nakitang attachment.",
    "attachments_listed": (
        "Nakalista lang ang mga attachment. Hindi kailanman binubuksan ng app ang mga ito."
    ),
    "unknown_type": "hindi alam na uri",
    "no_text": "Walang mababasang text sa email na ito.",
    "text_only": (
        "Text lang ang narito. Inalis ang mga larawan, format at gumaganang link para ligtas."
    ),
    "text_cut": "Ang unang {count} character lang ang ipinapakita.",
    "save_report": "I-save ang report",
    "download_md": "I-download bilang Markdown",
    "download_json": "I-download bilang JSON",
    "always_all_flags": (
        "Laging kasama sa na-save na report ang lahat ng red flag, kahit may naka-on na filter."
    ),
    "redact_on": (
        "Naka-on ang pagtatago. Nakatago sa na-save na report ang mga personal na detalyeng "
        "nakilala namin. Maaaring may makalusot, kaya basahin muna ito bago ibahagi. Buo pa rin "
        "ang email sa page na ito."
    ),
    "redact_off": (
        "Maaaring may mga pangalan at address mula sa email ang na-save na report. Para itago ang "
        "mga ito, i-on ang pagtatago sa itaas ng page."
    ),
    "file_empty": "Walang laman ang file na ito. I-save ulit ang email at subukan muli.",
    "file_unreadable": (
        "Hindi namin mabasa ang file na ito. I-save ulit ang email bilang .eml at subukan muli."
    ),
    "file_not_email": ("Mukhang hindi ito email file. Pumili ng file na naka-save bilang .eml."),
    "file_msg": (
        "Hindi mabasa rito ang mga .msg file ng Outlook. I-save ang email bilang .eml at subukan "
        "muli."
    ),
    "how_1_title": "I-save ang email",
    "how_1_text": (
        "I-download ang kahina-hinalang mensahe bilang .eml file. Nasa menu sa itaas kung paano."
    ),
    "how_2_title": "Ilagay ito rito",
    "how_2_text": (
        "Binabasa bilang text ang nagpadala, mga check, link, pananalita at attachment. "
        "Walang binubuksan."
    ),
    "how_3_title": "Basahin ang mga dahilan",
    "how_3_text": (
        "Ipinapaliwanag ang bawat red flag sa simpleng salita, kasama ang dapat mong gawin."
    ),
    "how_privacy": (
        "Sa computer na nagpapatakbo ng app pinoproseso ang file mo. Hindi ito sine-save ng app o "
        "ipinapadala sa ibang serbisyo. Gawa-gawa lang ang mga sample at walang gumaganang scam "
        "link."
    ),
}

STRINGS: Dict[str, Dict[str, str]] = {"en": _EN, "tl": _TL}

# Titles of the bundled samples, by file name. Samples without one keep their English title.
_SAMPLE_TITLES_TL: Dict[str, str] = {
    "01_gcash_verification.eml": "Pekeng GCash account verification",
    "02_bank_security_alert.eml": "Pekeng BDO security alert",
    "03_maya_promo.eml": "Pekeng Maya cashback promo",
    "04_parcel_delivery.eml": "Pekeng abiso ng parcel delivery",
    "05_legitimate_newsletter.eml": "Totoong newsletter ng tindahan",
}


def text(key: str, lang: str = "en", **values: object) -> str:
    """One label, with its {placeholders} filled in. Unknown languages fall back to English."""
    template = STRINGS.get(lang, _EN).get(key) or _EN[key]
    return template.format(**values) if values else template


def file_type_label(detected_type: str, lang: str = "en") -> str:
    """Plain name of a detected file type, or "" when it was not recognized."""
    key = f"type_{detected_type}"
    return text(key, lang) if key in _EN else ""


def sample_title(file: str, title: str, lang: str = "en") -> str:
    return _SAMPLE_TITLES_TL.get(file, title) if lang == "tl" else title
