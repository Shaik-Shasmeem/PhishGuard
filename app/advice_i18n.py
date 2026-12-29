"""Advice tips, verdict sentences and a few UI labels in English, Telugu and Hindi.

Every tip has a stable id (`advice_ids` in the API result); the English text is also returned as `advice`.
The dashboard and the printable report fetch this table from GET /advice/i18n and pick the language locally.
"OTP", "PIN", "CVV", "UPI", "1930" and "cybercrime.gov.in" are deliberately kept in Latin script: that is how
people see and say them in India, and they must match what is printed on cards and websites.
"""
from __future__ import annotations

LANGUAGES = {"en": "English", "te": "తెలుగు", "hi": "हिंदी"}
DEFAULT_LANG = "en"

MESSAGES: dict[str, dict[str, str]] = {
    # ---- action tips ----
    "share_secrets": {
        "en": "Never share your OTP, PIN, CVV or password with anyone. Banks and genuine companies never ask for them.",
        "te": "మీ OTP, PIN, CVV లేదా పాస్‌వర్డ్‌ను ఎవరికీ చెప్పకండి. బ్యాంకులు, నిజమైన కంపెనీలు వాటిని ఎప్పుడూ అడగవు.",
        "hi": "अपना OTP, PIN, CVV या पासवर्ड किसी को न बताएं। बैंक और असली कंपनियां ये कभी नहीं मांगतीं।",
    },
    "check_sender": {
        "en": "Check the sender's real email address, not just the name shown, and don't reply to it.",
        "te": "కనిపించే పేరు మాత్రమే కాదు, పంపినవారి అసలు ఈమెయిల్ అడ్రస్ చూడండి. దానికి రిప్లై ఇవ్వకండి.",
        "hi": "सिर्फ़ दिख रहा नाम नहीं, भेजने वाले का असली ईमेल पता देखें, और उसे जवाब न दें।",
    },
    "link_mismatch": {
        "en": "The link shows one address but goes to another. Don't click it; hover to see where it really leads.",
        "te": "ఈ లింక్ ఒక చిరునామా చూపిస్తోంది, కానీ వేరే చోటికి తీసుకెళ్తుంది. క్లిక్ చేయకండి; అది నిజంగా ఎక్కడికి వెళ్తుందో చూడటానికి దానిపై మౌస్ ఉంచండి.",
        "hi": "यह लिंक एक पता दिखाता है, लेकिन खुलता कहीं और है। इस पर क्लिक न करें; असली पता देखने के लिए उस पर माउस ले जाएं।",
    },
    "lookalike_chars": {
        "en": "Check the web address letter by letter: scammers swap look-alike characters (1 for l, 0 for o).",
        "te": "వెబ్ అడ్రస్‌ను అక్షరం అక్షరం చూడండి. మోసగాళ్లు ఒకేలా కనిపించే అక్షరాలను మారుస్తారు (l బదులు 1, o బదులు 0).",
        "hi": "वेब पता एक-एक अक्षर करके जांचें। ठग मिलते-जुलते अक्षर बदल देते हैं (l की जगह 1, o की जगह 0)।",
    },
    "dont_click": {
        "en": "Don't click the link. If you need the site, type its address yourself or use the official app.",
        "te": "ఈ లింక్‌ను క్లిక్ చేయకండి. ఆ సైట్ కావాలంటే మీరే అడ్రస్ టైప్ చేయండి, లేదా అధికారిక / అఫీషియల్ యాప్ వాడండి.",
        "hi": "लिंक पर क्लिक न करें। उस साइट की ज़रूरत हो तो खुद उसका पता टाइप करें या असली / ऑफ़िशियल ऐप इस्तेमाल करें।",
    },
    "urgency": {
        "en": "Urgency and threats are pressure tactics. Real companies don't make you act within hours.",
        "te": "తొందరపెట్టడం, బెదిరించడం మోసగాళ్ల పద్ధతి. నిజమైన కంపెనీలు కొన్ని గంటల్లోనే పని చేయాలని ఒత్తిడి చేయవు.",
        "hi": "जल्दबाज़ी कराना और धमकाना ठगों का तरीका है। असली कंपनियां आपको कुछ घंटों में ही कुछ करने के लिए मजबूर नहीं करतीं।",
    },
    "contact_official": {
        "en": "Contact the company through its official app or website, or the number on your card, not through this message.",
        "te": "ఈ మెసేజ్ ద్వారా కాకుండా, ఆ కంపెనీ అధికారిక / అఫీషియల్ యాప్, వెబ్‌సైట్, లేదా మీ కార్డ్ మీద ఉన్న నంబర్ ద్వారా సంప్రదించండి / కాంటాక్ట్ చేయండి.",
        "hi": "इस मैसेज के ज़रिए नहीं, बल्कि कंपनी के आधिकारिक / ऑफ़िशियल ऐप, वेबसाइट या अपने कार्ड पर दिए नंबर से संपर्क / कॉन्टैक्ट करें।",
    },
    "dont_click_any": {
        "en": "Don't click any links or call any numbers in this message.",
        "te": "ఈ మెసేజ్‌లోని ఏ లింక్‌నూ క్లిక్ చేయకండి, ఏ నంబర్‌కూ కాల్ చేయకండి.",
        "hi": "इस मैसेज में दिए किसी भी लिंक पर क्लिक न करें और किसी नंबर पर कॉल न करें।",
    },
    "report": {
        "en": "Report it at cybercrime.gov.in or call 1930 (National Cyber Crime Helpline).",
        "te": "cybercrime.gov.in లో ఫిర్యాదు / కంప్లైంట్ చేయండి, లేదా 1930 (నేషనల్ సైబర్ క్రైమ్ హెల్ప్‌లైన్) కు కాల్ చేయండి.",
        "hi": "cybercrime.gov.in पर शिकायत दर्ज करें, या 1930 (राष्ट्रीय साइबर क्राइम हेल्पलाइन) पर कॉल करें।",
    },
    "safe_note": {
        "en": "No tool is perfect: \"Safe\" means we found no warning signs, not a guarantee.",
        "te": "ఏ టూల్ కూడా పూర్తిగా సరైనది కాదు: “Safe” అంటే మాకు హెచ్చరిక సంకేతాలు / ఎలాంటి డౌట్ / రిస్క్ సైన్స్ కనిపించలేదని మాత్రమే, హామీ / గ్యారంటీ కాదు.",
        "hi": "कोई भी टूल पूरी तरह सही नहीं होता: “Safe” का मतलब है कि हमें कोई चेतावनी नहीं मिली, यह गारंटी नहीं है।",
    },
    "safe_verify": {
        "en": "If anything still feels off, check with the company through its official app or website before you act.",
        "te": "ఏదైనా ఇంకా అనుమానంగా అనిపిస్తే, ఏదైనా చేసే ముందు ఆ కంపెనీ అధికారిక / అఫీషియల్ యాప్ లేదా వెబ్‌సైట్ ద్వారా సరిచూసుకోండి / చెక్ చేసుకోండి.",
        "hi": "अगर फिर भी कुछ गड़बड़ लगे, तो कुछ भी करने से पहले कंपनी के ऑफ़िशियल ऐप या वेबसाइट पर चेक कर लें।",
    },
    # ---- verdict sentences ----
    "verdict_safe": {
        "en": "No strong signs of fraud found.",
        "te": "మోసానికి బలమైన సంకేతాలు ఏవీ కనిపించలేదు / ఇందులో మోసం ఉన్నట్లు అనిపించలేదు.",
        "hi": "धोखाधड़ी के कोई मज़बूत संकेत नहीं मिले।",
    },
    "verdict_suspicious": {
        "en": "Some warning signs. Do not click or reply until verified.",
        "te": "కొన్ని హెచ్చరిక సంకేతాలు ఉన్నాయి. నిర్ధారించుకునే వరకు / కన్ఫర్మ్ చేసుకునే వరకు క్లిక్ చేయకండి, రిప్లై ఇవ్వకండి.",
        "hi": "कुछ चेतावनी के संकेत हैं। कन्फ़र्म होने तक क्लिक न करें और जवाब न दें।",
    },
    "verdict_malicious": {
        "en": "Strong signs of phishing. Do not click, reply or share anything.",
        "te": "ఇది ఫిషింగ్ మోసం అనడానికి బలమైన సంకేతాలు ఉన్నాయి. క్లిక్ చేయకండి, రిప్లై ఇవ్వకండి, ఏదీ షేర్ చేయకండి.",
        "hi": "फ़िशिंग के मज़बूत संकेत हैं। क्लिक न करें, जवाब न दें और कुछ भी साझा / शेयर न करें।",
    },
    # ---- small UI labels that sit next to the advice ----
    "what_to_do": {"en": "What should I do?", "te": "నేను ఏం చేయాలి?", "hi": "मुझे क्या करना चाहिए?"},
    "download_report": {"en": "Download report", "te": "రిపోర్ట్ డౌన్‌లోడ్ చేయండి", "hi": "रिपोर्ट डाउनलोड करें"},
}

TIP_IDS = ("share_secrets", "check_sender", "link_mismatch", "lookalike_chars", "dont_click", "urgency",
           "contact_official", "dont_click_any", "report", "safe_note", "safe_verify")
VERDICT_IDS = ("verdict_safe", "verdict_suspicious", "verdict_malicious")


def tr(message_id: str, lang: str = DEFAULT_LANG) -> str:
    """Text for an id in `lang`, falling back to English for an unknown language."""
    m = MESSAGES[message_id]
    return m.get(lang) or m[DEFAULT_LANG]


def table() -> dict:
    return {"default": DEFAULT_LANG, "languages": LANGUAGES, "messages": MESSAGES}
