"""Plain-language text of a report in other languages. English is the source and the fallback.

Detectors write English. The Filipino text here is found by flag id, so a flag without a
translation simply stays in English.
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Dict, FrozenSet, List, Match, NamedTuple, Optional, Tuple

from .domains import find_imitated_brand
from .models import (
    AnalysisReport,
    AttachmentInfo,
    Category,
    LinkInfo,
    RedFlag,
    RiskLevel,
    Severity,
)
from .scoring import CRITICAL_SUMMARY

SUPPORTED_LANGS: Tuple[str, ...] = ("en", "tl")


class _Text(NamedTuple):
    title: str
    explanation: str
    why: str


_TL_FLAGS: Dict[str, _Text] = {
    # --- sender ---
    "missing_sender": _Text(
        "Walang malinaw na address ng nagpadala",
        "Hindi nakasulat sa file kung saang address galing ang email. Baka sira o kulang ang "
        "file, o baka hindi talaga ito email.",
        "Lahat ng normal na email ay may address ng nagpadala. Kung wala, walang makapagsasabi "
        "kung sino ang sumulat nito.",
    ),
    "display_name_spoof": _Text(
        "{brand} ang pangalang nakalagay, pero hindi sa {brand} ang address",
        'Ang pangalang nakikita mo ay "{name}", pero galing talaga ang email sa address na nasa '
        "{domain}.",
        "Kahit sino ay puwedeng maglagay ng kahit anong pangalan. Madalas pangalan lang ang "
        "ipinapakita sa cellphone, kaya umaasa ang mga scammer na hindi mo titingnan ang address.",
    ),
    "brand_from_free_mail": _Text(
        "{brand} ang pangalang nakalagay, pero libreng personal na email ang gamit",
        "Galing ang email sa address na nasa {domain}, isang libreng serbisyo kung saan kahit sino "
        "ay puwedeng gumawa ng account. Walang patunay na {brand} ang nagpadala nito.",
        "Sariling domain ang gamit ng mga kumpanya sa email. Libreng account ang gamit ng mga "
        "scammer dahil wala itong bayad at pumapasa sa mga technical na check.",
    ),
    "display_name_email_mismatch": _Text(
        "Ibang email address ang nakalagay sa pangalan ng nagpadala",
        "Nakasulat sa pangalan ang address na {shown}, pero ipinadala ang email mula sa {address}.",
        "Inilalagay nila sa pangalan ang address na pinagkakatiwalaan mo para hindi mo mapansin "
        "ang totoong address.",
    ),
    "lookalike_sender_domain": _Text(
        "Ginagaya ng address ng nagpadala ang {brand}",
        "Ang nakasulat pagkatapos ng @ ay {domain}. Mukha itong konektado sa {brand}, pero wala "
        "ito sa listahan namin ng mga domain na gamit ng {brand}.",
        "Kumukuha ang mga scammer ng address na halos kapareho ng sa totoong kumpanya, sa "
        "pag-asang mabilis mo lang itong babasahin.",
    ),
    "reply_to_mismatch": _Text(
        "Sa ibang address mapupunta ang reply mo",
        "Kapag nag-reply ka, mapupunta ang mensahe mo sa {address}, hindi sa nagpadalang nakikita "
        "mo.",
        "Nagpapakita ang mga scammer ng mukhang mapagkakatiwalaang nagpadala, pero sa sarili "
        "nilang mailbox napupunta ang mga reply. May mga totoong kumpanya ring gumagamit ng "
        "hiwalay na address, kaya tingnan din ang ibang senyales.",
    ),
    "return_path_mismatch": _Text(
        "Hindi tugma sa nagpadala ang nakatagong return address",
        "Kapag hindi naihatid ang email, babalik ito sa {domain}, pero ang sinasabing nagpadala ay "
        "{sender_domain}.",
        "Madalas makita sa return address kung sino talaga ang nagpadala. Puwede ring dahil ito sa "
        "mailing service, pero walang nagpapatunay dito na pinayagan iyon ng nagpadala.",
    ),
    "received_no_reverse_dns": _Text(
        "Dumaan sa server na walang nakarehistrong pangalan",
        "Isa sa mga server na nagdala ng email na ito ang walang pangalan, numero lang ({ip}).",
        "Karaniwang may nakarehistrong pangalan ang mga mail server ng kumpanya. Ang mga na-hack "
        "na computer at pansamantalang server ay madalas wala.",
    ),
    "received_helo_mismatch": _Text(
        "Hindi tugma ang sinabing pangalan ng isang mail server sa totoo nitong pangalan",
        "Nagpakilala ang server bilang {claimed}, pero ang nakarehistro nitong pangalan ay "
        "{actual}.",
        "Puwedeng magsabi ng kahit anong pangalan ang isang server, pero mas mahirap pekein ang "
        "nakarehistro. Kapag hindi tugma, baka may nagpapanggap na mail server ng ibang kumpanya.",
    ),
    "received_time_anomaly": _Text(
        "Baligtad ang oras ng pagpapadala",
        "May server na nagsabing naipasa na nito ang email bago pa ito matanggap ng naunang "
        "server.",
        "Minsan ay nagdadagdag ang mga scammer ng pekeng tala para itago kung saan nagsimula ang "
        "email. Puwede ring mali lang ang orasan ng isang server.",
    ),
    "received_time_gap": _Text(
        "Ilang araw ang agwat ng mga petsa sa email na ito",
        "Hindi nagtutugma ang petsa ng email at ang oras na itinala ng mga server na nagdala nito.",
        "Karaniwang dumarating ang email sa loob ng ilang minuto, at sumusuko ang mga server "
        "pagkatapos ng mga limang araw. Kapag mas malaki ang agwat, baka pineke ang petsa. Puwede "
        "ring mali lang ang orasan o naantala ang mensahe.",
    ),
    # --- authentication ---
    "auth_missing": _Text(
        "Walang resulta ng identity check sa file na ito",
        "Walang resulta ng SPF, DKIM o DMARC sa file, kaya hindi namin makumpirma kung sino "
        "talaga ang nagpadala.",
        "Karaniwang itinatala ng email provider ang mga check na ito pagdating ng email. Baka "
        "nawala lang dahil sa paraan ng pag-save ng file, kaya kulang lang ito sa impormasyon at "
        "hindi patunay na scam.",
    ),
    "spf_fail": _Text(
        "Bagsak sa SPF: hindi aprubado ang server na nagpadala",
        "May listahan ang may-ari ng domain ng mga server na puwedeng magpadala ng email nila. "
        "Galing ang email na ito sa server na wala sa listahan.",
        "Para itong sulat na may pangalan ng bangko pero hindi ang bangko ang naghulog. Puwede rin "
        "itong mangyari kapag awtomatikong na-forward ang email.",
    ),
    "spf_softfail": _Text(
        "SPF soft fail: malamang hindi aprubado ang server na nagpadala",
        "Ayon sa may-ari ng domain, malamang hindi pinapayagan ang server na ito na magpadala ng "
        "email nila.",
        "Mas mahina itong babala kaysa sa tuluyang pagbagsak, pero bihira itong mangyari sa "
        "totoong email ng kumpanya.",
    ),
    "spf_none": _Text(
        "Hindi makumpirma ng SPF ang server na nagpadala",
        "Walang magamit na listahan ng mga aprubadong server para masuri ang email na ito.",
        "Halos lahat ng kilalang kumpanya ay may ganitong listahan. Ang mga bagong domain ng "
        "scammer ay madalas wala.",
    ),
    "dkim_fail": _Text(
        "Bagsak sa DKIM: sira ang digital na selyo",
        "May digital na pirma ang email, pero hindi ito pumasa nang suriin.",
        "Isipin mong sirang selyo ito ng sobre. Baka binago ang mensahe habang ipinapadala, o "
        "pineke ang pirma.",
    ),
    "dkim_none": _Text(
        "Hindi makumpirma ng DKIM ang email: walang valid na digital na selyo",
        "Walang magamit na digital na pirma ang email, kaya walang patunay na hindi ito binago.",
        "Pinipirmahan ng mga bangko at e-wallet ang mga email nila. Hindi karaniwan sa kanila ang "
        "walang pirma.",
    ),
    "dmarc_fail": _Text(
        "Bagsak sa DMARC: hindi napatunayan ang nakikitang nagpadala",
        "Tinitingnan ng DMARC kung tugma ang address na nakikita mo sa server o pirmang nasa likod "
        "nito. Dito, hindi sila tugma.",
        "Isa ito sa pinakamalakas na senyales na peke ang address na nasa From.",
    ),
    "dmarc_none": _Text(
        "Hindi makumpirma ng DMARC ang nakikitang nagpadala",
        "Walang magamit na DMARC policy ang domain ng nagpadala. Ito ang patakarang pumipigil sa "
        "iba na pekein ang pangalan nila.",
        "Kung wala ito, mas madali para sa iba na magpadala ng email gamit ang pangalang iyon.",
    ),
    "dkim_misaligned": _Text(
        "Sa iba ang digital na selyo ng email",
        "Pinirmahan ang email ng {signer}, hindi ng {sender_domain} na siyang nakikita mong "
        "nagpadala.",
        "Ang valid na pirma ay patunay lang kung sino ang pumirma. Pumipirma ang mga scammer gamit "
        "ang sarili nilang domain habang ipinapakita ang pangalang pinagkakatiwalaan mo. Puwede "
        "ring dahil ito sa mailing service.",
    ),
    "auth_headers_conflict": _Text(
        "Mukhang peke ang resulta ng identity check",
        "May mga resulta ng identity check sa email na hindi tugma sa iba pang tala ng pagpapadala "
        "nito.",
        "Puwedeng magdagdag ang mga scammer ng pekeng tala na nagsasabing pumasa ang email. Ang "
        "tala lang ng sarili mong email provider ang dapat paniwalaan.",
    ),
    # --- links ---
    "link_text_mismatch": _Text(
        "May link na iba ang nakasulat sa totoong pupuntahan",
        "Isang website ang nakasulat sa link, pero ibang website ang magbubukas kapag pinindot mo.",
        "Matagal nang paraan ito ng panlilinlang. Pinagkakatiwalaan mong address ang nababasa mo, "
        "pero sa iba ka dadalhin.",
    ),
    "lookalike_domain": _Text(
        "May link na gumagaya sa website ng kilalang kumpanya",
        "Gamit ng link ang pangalan ng kumpanya o halos kaparehong baybay, pero wala ito sa "
        "listahan namin ng mga website ng kumpanyang iyon.",
        "Ang mga pekeng login page ay madalas nasa address na mukhang tama sa unang tingin.",
    ),
    "ip_url": _Text(
        "May link na papunta sa numero lang, hindi sa pangalan ng website",
        "Numero ang address na pupuntahan ng link sa halip na karaniwang pangalan ng website.",
        "Sariling pangalan ang gamit ng mga totoong kumpanya sa mga link nila. Kapag numero lang, "
        "madalas pansamantala o na-hack na server ito.",
    ),
    "dangerous_scheme": _Text(
        "May link na sumusubok magpatakbo ng code o magbukas ng nakatagong laman",
        "Hindi papunta sa website ang link na ito. May sarili itong utos o laman.",
        "Puwedeng magpakita ng pekeng page o magpatakbo ng script ang ganitong link nang hindi "
        "dumadaan sa website na masusuri mo.",
    ),
    "userinfo_url": _Text(
        "May link na nagtatago ng totoong pupuntahan sa likod ng @",
        "Palamuti lang ang lahat ng nasa unahan ng @ sa link na ito. Ang totoong website ay ang "
        "nasa likod nito.",
        "Ang link na gaya ng bank.com@other.site ay mukhang sa bangko, pero ibang site ang "
        "binubuksan.",
    ),
    "punycode_url": _Text(
        "May link na gumagamit ng mga espesyal na letrang kamukha ng karaniwan",
        "May mga letra sa pangalan ng website na galing sa ibang alpabeto o may tuldik.",
        "May mga letrang banyaga na kamukhang-kamukha ng sa atin, kaya puwedeng magmukhang tama "
        "ang pekeng pangalan.",
    ),
    "suspicious_tld": _Text(
        "May link na ang dulo ay madalas makita sa mga scam",
        "Hindi .com o .ph ang dulo ng website. Madalas abusuhin ang dulong ito, o hindi ito "
        "kailanman puwedeng maging totoong website.",
        "Napakamura ng ilang dulo ng website, kaya maramihan itong binibili ng mga scammer at "
        "itinatapon pagkatapos gamitin.",
    ),
    "url_shortener": _Text(
        "May pinaikling link na nagtatago kung saan ito papunta",
        "Gumamit ng serbisyong nagpapaikli ng link, kaya hindi mo makita ang totoong pupuntahan.",
        "Walang dahilan ang mga bangko at e-wallet para itago sa iyo ang sarili nilang address.",
    ),
    "insecure_http": _Text(
        "May link na hindi encrypted",
        "Nagsisimula ang link sa http:// sa halip na https://.",
        "Puwedeng mabasa ng iba ang anumang i-type mo sa ganitong page. Laging https ang mga "
        "totoong login page.",
    ),
    "abused_hosting": _Text(
        "May link na papunta sa libreng page o form na kahit sino ay makakagawa",
        "Humihingi ang email ng pribadong detalye, pera o mabilis na aksyon, o gumagamit ng "
        "pangalan ng kumpanya. Pero ang link ay papunta sa page sa libreng serbisyo, hindi sa "
        "sariling website ng kumpanya.",
        "Ginagamit ng mga scammer ang mga serbisyong ito dahil mukhang maayos ang address at wala "
        "itong bayad. Hindi kumukuha ng detalye ang mga bangko at e-wallet sa mga libreng form.",
    ),
    "qr_code_link": _Text(
        "May link na nakatago sa QR code",
        "May larawan sa email na may QR code, at may laman itong link papunta sa isang website.",
        "Hindi mo makikita ang address bago mo i-scan ang code. Gumagamit ng QR code ang mga "
        "scammer para makalusot sa mga check at para sa cellphone mo buksan ang page.",
    ),
    # --- content ---
    "credential_request": _Text(
        "Hinihingi ang password, code o detalye ng account mo",
        "Gusto ng email na kumpirmahin mo ang iyong account o ibigay ang pribadong detalye para "
        "makapag-login.",
        "Hindi hinihingi ng mga bangko at e-wallet ang password, MPIN o OTP mo sa email. Kapag "
        "nakuha ito ng iba, puwede nilang ubusin ang laman ng account mo.",
    ),
    "threat_language": _Text(
        "Tinatakot kang may mawawala sa iyo",
        "May babala ang email na may masamang mangyayari, gaya ng pag-lock ng account o pagbalik "
        "ng parcel sa nagpadala.",
        "Kapag natatakot, napapakilos agad ang tao bago makapag-isip. Bihirang manakot sa email "
        "ang mga totoong kumpanya.",
    ),
    "urgency_language": _Text(
        "Minamadali ka",
        "Nagbibigay ang email ng maikling palugit o pinapakilos ka agad.",
        "Sinasadya ang pagmamadali para wala ka nang oras na magtanong sa kumpanya o sa kakilala.",
    ),
    "reward_bait": _Text(
        "Nag-aalok ng premyo o libreng pera",
        "Nangangako ang email ng reward, cashback o premyo na hindi mo naman hiningi.",
        "Kapag parang napakaganda para maging totoo, malamang hindi nga totoo. Pain lang ang "
        "premyo para makuha ang detalye mo.",
    ),
    "payment_request": _Text(
        "Pinagbabayad ka ng fee",
        "Humihingi ang email ng bayad, kadalasan ay maliit lang, bago raw magpatuloy ang proseso.",
        "Parang walang mawawala sa maliit na bayad, pero sa payment page ninanakaw ang detalye ng "
        "card o e-wallet mo.",
    ),
    "generic_greeting": _Text(
        "Hindi ka binati sa pangalan mo",
        "Pangkalahatang pagbati ang gamit ng email sa halip na ang pangalan mo.",
        "Alam ng mga kumpanyang may account ka ang pangalan mo. Iisang mensahe lang ang "
        "ipinapadala ng mga scammer sa libo-libong tao.",
    ),
    "credential_form": _Text(
        "May form na humihingi ng password, code o card",
        "May mga kahon sa loob ng mismong email kung saan pinapa-type ang mga pribadong detalye "
        "mo.",
        "Hindi kailanman kumukuha ang mga totoong kumpanya ng password, PIN, OTP o card number sa "
        "loob ng email. Diretso sa nagpadala ang anumang i-type mo.",
    ),
    "html_form": _Text(
        "May form na pinasasagutan",
        "May mga kahong puwedeng pag-type-an sa loob ng mismong email.",
        "May ilang survey at newsletter na ganito, pero napupunta sa gumawa ng form ang anumang "
        "i-type mo. Huwag maglagay ng pribadong detalye.",
    ),
    # --- attachments ---
    "disguised_program": _Text(
        "May attachment na nagpapanggap na ligtas na file",
        "Ayon sa pangalan, dokumento o larawan ito, pero ang totoo ay program, script o web page "
        "ito na nagpapatakbo ng code.",
        "Ginagamit ang maling pangalan para magmukhang ligtas buksan ang mapanganib na file. "
        "Walang dahilan ang mga totoong nagpapadala para gawin ito.",
    ),
    "html_smuggling": _Text(
        "May nakalakip na web page na palihim na gumagawa ng ibang file",
        "May nakatagong file sa loob ng page, at isinulat ito para i-save ang file na iyon sa "
        "device mo.",
        "Ganito itinatago ng mga scammer ang mapanganib na file para hindi ito makita ng virus "
        "check sa email.",
    ),
    "double_extension": _Text(
        "May attachment na nagtatago kung anong klaseng file ito",
        "Pinagmukhang dokumento o larawan ang pangalan ng file, pero iba ang totoong uri nito.",
        "Maraming computer ang nagtatago ng dulo ng pangalan ng file, kaya ang program na "
        "waybill.pdf.exe ay lumalabas na waybill.pdf lang.",
    ),
    "dangerous_attachment": _Text(
        "May attachment na puwedeng magpatakbo ng program sa device mo",
        "Program o script ang nakalakip na file, hindi dokumento.",
        "Kapag binuksan mo, puwede itong mag-install ng software na nagnanakaw ng password o "
        "nagla-lock ng mga file mo. Hindi nag-eemail ng program ang mga totoong kumpanya sa "
        "customer.",
    ),
    "html_attachment": _Text(
        "Web page ang isang attachment",
        "Magbubukas sa browser mo ang nakalakip na file na parang website.",
        "Naglalakip ang mga scammer ng pekeng login page dahil wala itong web address na masusuri "
        "mo o ng email provider mo.",
    ),
    "macro_attachment": _Text(
        "May attachment na Office file na puwedeng may code",
        "Ang ganitong uri ng Office file ay puwedeng magpatakbo ng maliliit na program na "
        "tinatawag na macro.",
        "Ipinapapindot sa iyo ng mga scammer ang Enable Content para gumana ang nakatagong code.",
    ),
    "archive_attachment": _Text(
        "Naka-compress ang isang attachment",
        "Parang nakabalot ang nakalakip na file, kaya hindi mo makikita ang laman bago mo buksan.",
        "Ganito binabalot ng mga scammer ang mapanganib na file para makalusot sa virus check.",
    ),
    "file_type_mismatch": _Text(
        "Hindi tugma ang isang attachment sa uri ng file na nasa pangalan nito",
        "Magkaiba ang pangalan at ang totoong laman ng file.",
        "Puwedeng simpleng pagkakamali lang ito, pero paraan din ito para makalusot ang file sa "
        "mga check ng email.",
    ),
}

# Short notes beside one link or one attachment.
_TL_REASONS: Dict[str, str] = {
    "link_text_mismatch": "Iba ang nakasulat na website sa totoong bubuksan",
    "lookalike_domain": "Ginagaya ang website ng kilalang kumpanya",
    "ip_url": "Papunta sa numero lang, hindi sa pangalan ng website",
    "dangerous_scheme": "May code o nakatagong laman sa halip na website",
    "userinfo_url": "Itinatago ang totoong site sa likod ng @",
    "punycode_url": "May mga espesyal na letrang kamukha ng karaniwan",
    "suspicious_tld": "Ang dulo ng address ay madalas makita sa scam o hindi totoong website",
    "url_shortener": "Pinaikli, kaya nakatago ang totoong pupuntahan",
    "insecure_http": "Hindi encrypted (http)",
    "abused_hosting": "Libreng page o form na kahit sino ay makakagawa",
    "qr_code_link": "Nakatago sa QR code",
    "disguised_program": "Iba ang laman sa sinasabi ng pangalan, at puwedeng magpatakbo ng code",
    "html_smuggling": "Web page na naglalabas ng nakatagong file",
    "double_extension": "Itinatago ng pangalan ang totoong uri ng file",
    "dangerous_attachment": "Puwedeng magpatakbo ng program",
    "html_attachment": "Nagbubukas bilang web page, karaniwang paraan ng pekeng login",
    "macro_attachment": "Office file na puwedeng magpatakbo ng code",
    "archive_attachment": "Naka-compress, hindi makita ang laman",
    "file_type_mismatch": "Hindi tugma ang laman sa pangalan ng file",
}

_TL_SUMMARIES: Dict[RiskLevel, str] = {
    RiskLevel.LOW: (
        "Kaunti o walang nakitang senyales ng scam. Hindi ito garantiya, kaya mag-ingat pa rin sa "
        "mga link at sa mga humihingi ng personal na detalye."
    ),
    RiskLevel.MEDIUM: (
        "May mga bagay sa email na ito na hindi nagtutugma. Huwag munang mag-click o mag-reply "
        "hangga't hindi mo natatanong ang kumpanya sa opisyal nitong app o website."
    ),
    RiskLevel.HIGH: (
        "Maraming malinaw na senyales ng phishing ang email na ito. Huwag i-click ang mga link, "
        "huwag buksan ang mga attachment, at huwag mag-reply."
    ),
}
_TL_CRITICAL_SUMMARY = (
    "May mapanganib na laman ang email na ito, at sapat na iyon para ituring itong phishing. "
    "Huwag i-click ang mga link, huwag buksan ang mga attachment, at huwag mag-reply."
)

_ADVICE: Dict[str, Dict[RiskLevel, Tuple[str, ...]]] = {
    "en": {
        RiskLevel.HIGH: (
            "Do not click links, open attachments, or reply.",
            "Contact the company yourself, using its official app or the number on your card "
            "or its official website. Do not use contact details from this email.",
            "Report it to the company being imitated, and mark it as phishing in your email app. "
            "Then delete it.",
            "If you already gave a password, PIN, OTP or card details, contact your bank or "
            "e-wallet through its official app or number right away, and change that password.",
        ),
        RiskLevel.MEDIUM: (
            "Do not click links or open attachments until you have confirmed the email is real.",
            "Check with the company through its official app, or a number you found yourself.",
            "Never share an OTP, PIN or password, whatever reason the email gives.",
            "If the company says it did not send this, report it as phishing and delete it.",
        ),
        RiskLevel.LOW: (
            "A Low result is not a guarantee. New or careful scams can pass these checks.",
            "If you were not expecting this email, open the company's official app or type its "
            "address yourself instead of using the links.",
            "Never share an OTP, PIN or password by email.",
            "If something still feels wrong, ask the company through its official app or number, "
            "and report the email if it turns out to be fake.",
        ),
    },
    "tl": {
        RiskLevel.HIGH: (
            "Huwag mag-click ng link, magbukas ng attachment, o mag-reply.",
            "Ikaw mismo ang kumontak sa kumpanya gamit ang opisyal nitong app o website, o ang "
            "numerong nasa card mo. Huwag gamitin ang contact details na nasa email.",
            "I-report ito sa kumpanyang ginagaya, at i-mark bilang phishing sa email app mo. "
            "Pagkatapos, i-delete ito.",
            "Kung nakapagbigay ka na ng password, PIN, OTP o detalye ng card, kontakin agad ang "
            "bangko o e-wallet mo sa opisyal nitong app o numero, at palitan ang password na iyon.",
        ),
        RiskLevel.MEDIUM: (
            "Huwag mag-click ng link o magbukas ng attachment hangga't hindi mo nakukumpirmang "
            "totoo ang email.",
            "Magtanong sa kumpanya gamit ang opisyal nitong app, o sa numerong ikaw mismo ang "
            "naghanap.",
            "Huwag ibigay kahit kanino ang OTP, PIN o password mo, anuman ang dahilang sabihin sa "
            "email.",
            "Kung sabihin ng kumpanya na hindi sila ang nagpadala, i-report ito bilang phishing at "
            "i-delete.",
        ),
        RiskLevel.LOW: (
            "Hindi garantiya ang resultang Mababa. May mga bago o maingat na scam na nakakalusot "
            "sa mga check na ito.",
            "Kung hindi mo inaasahan ang email na ito, buksan ang opisyal na app ng kumpanya o "
            "ikaw mismo ang mag-type ng address nito sa halip na gamitin ang mga link.",
            "Huwag ibigay ang OTP, PIN o password mo sa email.",
            "Kung may kutob ka pa ring mali, magtanong sa kumpanya gamit ang opisyal nitong app o "
            "numero, at i-report ang email kung peke pala.",
        ),
    },
}

_TL_LEVELS = {RiskLevel.LOW: "Mababa", RiskLevel.MEDIUM: "Katamtaman", RiskLevel.HIGH: "Mataas"}
_TL_SEVERITIES = {Severity.LOW: "mababa", Severity.MEDIUM: "katamtaman", Severity.HIGH: "mataas"}
_TL_CATEGORIES = {
    Category.SENDER: "Nagpadala at mga header",
    Category.AUTHENTICATION: "Identity check (SPF, DKIM, DMARC)",
    Category.LINKS: "Mga link",
    Category.CONTENT: "Pananalita",
    Category.ATTACHMENTS: "Mga attachment",
}

_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def _known(lang: str) -> str:
    return lang if lang in SUPPORTED_LANGS else "en"


def translated_flag_ids() -> FrozenSet[str]:
    return frozenset(_TL_FLAGS)


def localize_report(report: AnalysisReport, lang: str = "en") -> AnalysisReport:
    """Return the report in this language. The original report is never changed."""
    lang = _known(lang)
    email = replace(
        report.email,
        links=[_localize_link(link, lang) for link in report.email.links],
        attachments=[_localize_attachment(item, lang) for item in report.email.attachments],
        headers=dict(report.email.headers),
        raw_headers=list(report.email.raw_headers),
        received=list(report.email.received),
    )
    return replace(
        report,
        summary=_summary(report) if lang == "tl" else report.summary,
        flags=[localize_flag(flag, lang) for flag in report.flags],
        category_scores=dict(report.category_scores),
        email=email,
        lang=lang,
    )


def _summary(report: AnalysisReport) -> str:
    # The scoring module decides when a single critical sign made the result High.
    if report.summary == CRITICAL_SUMMARY:
        return _TL_CRITICAL_SUMMARY
    return _TL_SUMMARIES[report.level]


def localize_flag(flag: RedFlag, lang: str = "en") -> RedFlag:
    copy = replace(flag, evidence=list(flag.evidence), params=dict(flag.params))
    text = _TL_FLAGS.get(flag.id) if _known(lang) == "tl" else None
    if text is None:
        return copy
    title, explanation, why = (_fill(template, flag.params) for template in text)
    if title is None or explanation is None or why is None:
        return copy  # a value is missing, so keep the complete English sentence
    return replace(copy, title=title, explanation=explanation, why_it_matters=why)


def _fill(template: str, params: Dict[str, str]) -> Optional[str]:
    """Put the values in, in one pass, so braces inside a value are never read as a placeholder."""
    if any(not params.get(name) for name in _PLACEHOLDER.findall(template)):
        return None

    def value(match: Match[str]) -> str:
        return str(params[match.group(1)])

    return _PLACEHOLDER.sub(value, template)


def _localize_link(link: LinkInfo, lang: str) -> LinkInfo:
    reasons = _reasons(link.reasons, link.reason_ids, lang)
    if lang == "tl" and len(reasons) == len(link.reason_ids):
        brand = find_imitated_brand(link.domain) if "lookalike_domain" in link.reason_ids else None
        if brand:
            reasons[link.reason_ids.index("lookalike_domain")] = f"Ginagaya ang {brand.label}"
    return replace(link, reasons=reasons, reason_ids=list(link.reason_ids))


def _localize_attachment(item: AttachmentInfo, lang: str) -> AttachmentInfo:
    return replace(
        item,
        reasons=_reasons(item.reasons, item.reason_ids, lang),
        reason_ids=list(item.reason_ids),
    )


def _reasons(reasons: List[str], ids: List[str], lang: str) -> List[str]:
    if lang != "tl" or len(reasons) != len(ids):
        return list(reasons)
    return [_TL_REASONS.get(flag_id, reason) for flag_id, reason in zip(ids, reasons)]


def level_label(level: RiskLevel, lang: str = "en") -> str:
    return _TL_LEVELS[level] if _known(lang) == "tl" else level.value


def severity_label(severity: Severity, lang: str = "en") -> str:
    return _TL_SEVERITIES[severity] if _known(lang) == "tl" else severity.value


def category_label(category: Category, lang: str = "en") -> str:
    return _TL_CATEGORIES[category] if _known(lang) == "tl" else category.label


def advice_for(level: RiskLevel, lang: str = "en") -> List[str]:
    """What to do now, as short steps."""
    return list(_ADVICE[_known(lang)][level])
