"""Explainable scam-signal analysis for English, Hindi and Punjabi messages."""
from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlsplit

URL_SHORTENERS={"bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","rb.gy","shorturl.at","ow.ly","tiny.cc","buff.ly"}
SUSPICIOUS_TERMS={"verify","verification","kyc","urgent","suspend","blocked","claim","prize","winner","refund","payment","bank","update","free","gift","reward","otp","password","wallet","login"}
MESSAGE_PATTERNS=[
(r"\b(otp|one.?time password)\b|ओटीपी|ਓਟੀਪੀ","otp"),
(r"\b(urgent|immediately|within \d+ hours?|act now|last chance)\b|तुरंत|अभी|जल्दी|ਤੁਰੰਤ|ਹੁਣੇ","urgency"),
(r"\b(kyc|account.{0,25}(block|suspend)|blocked|suspended)\b|खाता.{0,12}(बंद|ब्लॉक)|बंद.{0,12}खाता|ਖਾਤਾ.{0,12}(ਬੰਦ|ਬਲੌਕ)|ਬੰਦ.{0,12}ਖਾਤਾ","account"),
(r"\b(prize|lottery|winner|won|gift card|free reward)\b|इनाम|लॉटरी|जीतें|ਜਿੱਤ|ਇਨਾਮ|ਲਾਟਰੀ","prize"),
(r"\b(click|tap|open)\b.{0,40}\b(link|here|below)\b|लिंक पर क्लिक|यहाँ क्लिक|ਲਿੰਕ ਤੇ ਕਲਿੱਕ|ਇੱਥੇ ਕਲਿੱਕ","link"),
(r"\b(send|pay|transfer)\b.{0,40}\b(money|fee|rupees?|inr|upi)\b|पैसे भेजें|रुपये भेजें|भुगतान करें|ਪੈਸੇ ਭੇਜੋ|ਰੁਪਏ ਭੇਜੋ|ਭੁਗਤਾਨ ਕਰੋ","payment"),
(r"\b(refund|cashback)\b|रिफंड|कैशबैक|ਵਾਪਸੀ|ਕੈਸ਼ਬੈਕ","refund"),
(r"\b(collect request|request money|approve payment|upi pin|pin to receive)\b|कलेक्ट रिक्वेस्ट|पैसे प्राप्त करने के लिए.{0,20}पिन|यूपीआई पिन|ਕਲੈਕਟ ਬੇਨਤੀ|ਪੈਸੇ ਲੈਣ ਲਈ.{0,20}ਪਿੰਨ|ਯੂਪੀਆਈ ਪਿੰਨ","upi"),
(r"\b(share|send|tell me)\b.{0,30}\b(otp|pin|password)\b|ओटीपी.{0,20}(बताएं|भेजें|साझा)|पिन.{0,20}(बताएं|भेजें|साझा)|ਓਟੀਪੀ.{0,20}(ਦੱਸੋ|ਭੇਜੋ|ਸਾਂਝਾ)|ਪਿੰਨ.{0,20}(ਦੱਸੋ|ਭੇਜੋ|ਸਾਂਝਾ)","secret"),
]
EXPLANATIONS={
"en":{"otp":"Mentions an OTP. Never share an OTP with another person.","urgency":"Uses urgency or pressure to make you act quickly.","account":"Threatens account restriction or asks for KYC/account verification.","prize":"Uses a prize or reward claim, a common social-engineering lure.","link":"Urges you to open a link.","payment":"Asks for a payment or money transfer.","refund":"Mentions a refund or cashback that may be used as bait.","upi":"Mentions a UPI collect/payment approval flow. Never enter your UPI PIN to receive money.","secret":"Requests confidential authentication information."},
"hi":{"otp":"OTP का उल्लेख है। अपना OTP किसी दूसरे व्यक्ति के साथ साझा न करें।","urgency":"जल्दी कार्रवाई करने का दबाव बनाया जा रहा है।","account":"खाता बंद/ब्लॉक करने की धमकी या KYC सत्यापन की मांग है।","prize":"इनाम या लॉटरी का लालच दिया जा रहा है।","link":"आपको किसी लिंक को खोलने के लिए कहा जा रहा है।","payment":"पैसे भेजने या भुगतान करने की मांग है।","refund":"रिफंड या कैशबैक का लालच हो सकता है।","upi":"UPI कलेक्ट/पेमेंट अप्रूवल का संकेत है। पैसे पाने के लिए UPI PIN कभी न डालें।","secret":"गोपनीय OTP, PIN या पासवर्ड मांगा जा रहा है।"},
"pa":{"otp":"OTP ਦਾ ਜ਼ਿਕਰ ਹੈ। ਆਪਣਾ OTP ਕਿਸੇ ਹੋਰ ਨਾਲ ਸਾਂਝਾ ਨਾ ਕਰੋ।","urgency":"ਤੁਰੰਤ ਕਾਰਵਾਈ ਕਰਨ ਲਈ ਦਬਾਅ ਬਣਾਇਆ ਜਾ ਰਿਹਾ ਹੈ।","account":"ਖਾਤਾ ਬੰਦ/ਬਲੌਕ ਕਰਨ ਦੀ ਧਮਕੀ ਜਾਂ KYC ਤਸਦੀਕ ਦੀ ਮੰਗ ਹੈ।","prize":"ਇਨਾਮ ਜਾਂ ਲਾਟਰੀ ਦਾ ਲਾਲਚ ਦਿੱਤਾ ਜਾ ਰਿਹਾ ਹੈ।","link":"ਤੁਹਾਨੂੰ ਕੋਈ ਲਿੰਕ ਖੋਲ੍ਹਣ ਲਈ ਕਿਹਾ ਜਾ ਰਿਹਾ ਹੈ।","payment":"ਪੈਸੇ ਭੇਜਣ ਜਾਂ ਭੁਗਤਾਨ ਕਰਨ ਦੀ ਮੰਗ ਹੈ।","refund":"ਰਿਫੰਡ ਜਾਂ ਕੈਸ਼ਬੈਕ ਦਾ ਲਾਲਚ ਹੋ ਸਕਦਾ ਹੈ।","upi":"UPI ਕਲੈਕਟ/ਭੁਗਤਾਨ ਮਨਜ਼ੂਰੀ ਦਾ ਸੰਕੇਤ ਹੈ। ਪੈਸੇ ਲੈਣ ਲਈ UPI PIN ਕਦੇ ਨਾ ਭਰੋ।","secret":"ਗੁਪਤ OTP, PIN ਜਾਂ ਪਾਸਵਰਡ ਮੰਗਿਆ ਜਾ ਰਿਹਾ ਹੈ।"}}
def _risk(score:int)->str:
    return "high" if score>=55 else "suspicious" if score>=25 else "low"
def _normalise_url(raw_url:str):
    value=raw_url.strip()
    if not value or len(value)>2048: raise ValueError("Enter a URL between 1 and 2048 characters.")
    candidate=value if "://" in value else f"https://{value}"
    try:
        parts=urlsplit(candidate); host=(parts.hostname or "").lower().rstrip("."); port=parts.port
    except ValueError as exc: raise ValueError("This URL is not formatted correctly.") from exc
    if parts.scheme.lower() not in {"http","https"} or not host: raise ValueError("Only valid http:// or https:// web addresses can be checked.")
    if any(ord(c)<32 or c.isspace() for c in value): raise ValueError("The URL contains spaces or control characters.")
    return value,parts,host,port
def analyze_url(raw_url:str)->dict:
    value,parts,host,port=_normalise_url(raw_url); score=0; findings=[]
    def flag(points:int,message:str):
        nonlocal score
        score+=points; findings.append(message)
    if parts.username is not None or parts.password is not None or "@" in parts.netloc: flag(40,"The address contains user-info or an @ symbol, which can disguise the real destination.")
    try:
        ipaddress.ip_address(host); flag(30,"The destination uses a raw IP address instead of a recognisable domain.")
    except ValueError:
        if host.startswith("xn--") or ".xn--" in host: flag(25,"The domain uses punycode. Check carefully for look-alike characters.")
        if "." not in host and host!="localhost": flag(15,"The hostname is not a normal fully-qualified public domain.")
    if host in URL_SHORTENERS: flag(20,"This is a URL-shortening service, so the final destination is hidden.")
    if len(host.split("."))>=5: flag(15,"The domain has an unusually large number of subdomains.")
    if len(value)>160: flag(10,"The URL is unusually long.")
    if parts.scheme.lower()=="http": flag(10,"The connection uses HTTP rather than encrypted HTTPS.")
    if port and port not in {80,443}: flag(10,"The address specifies an uncommon web port.")
    matched=sorted(term for term in SUSPICIOUS_TERMS if term in value.lower())
    if matched: flag(min(20,4*len(matched)),"The URL contains account, payment or pressure-related terms: "+", ".join(matched[:5])+".")
    if not findings: findings.append("No warning signs were found by the local heuristic checks.")
    score=min(score,100); risk=_risk(score)
    return {"kind":"url","risk":risk,"score":score,"title":{"high":"High risk indicators found","suspicious":"Some warning signs found","low":"No warning signs found by local checks"}[risk],"summary":"This is a heuristic assessment. A low score does not prove a website is safe.","findings":findings,"checked_value":value,"reputation":{"provider":"Google Safe Browsing","status":"not_configured","matches":[]}}
def _masked_phone(value:str)->str:
    digits=re.sub(r"\D","",value)
    return ("+91 " if digits.startswith("91") and len(digits)==12 else "")+"******"+digits[-4:]
def analyze_message(message:str,language:str="en")->dict:
    value=message.strip()
    if not value or len(value)>5000: raise ValueError("Enter a message between 1 and 5000 characters.")
    lang=language if language in EXPLANATIONS else "en"
    findings=[]; score=0; matched=set()
    for pattern,key in MESSAGE_PATTERNS:
        if re.search(pattern,value,flags=re.IGNORECASE):
            matched.add(key); findings.append(EXPLANATIONS[lang][key])
            score += 35 if key=="upi" else 22 if len(findings)<=2 else 12
    known_handles={"ybl","ibl","axl","upi","okaxis","oksbi","okhdfcbank","okicici","paytm","apl","sbi","hdfcbank","icici","axisbank","barodampay","kotak"}
    candidates=sorted(set(re.findall(r"(?i)\b[a-z0-9._-]{2,}@[a-z0-9.-]{2,}\b",value)))
    upi_ids=[item for item in candidates if item.rsplit("@",1)[1].lower() in known_handles]
    phone_matches=re.findall(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)",value)
    indicators=[]
    if upi_ids:
        indicators.append({"type":"possible_upi_id","count":len(upi_ids),"masked":["***@"+item.split("@",1)[1] for item in upi_ids[:5]]})
        findings.append("A possible UPI ID is present. Its presence alone does not indicate fraud; verify the recipient name in your payment app.")
    if phone_matches:
        indicators.append({"type":"indian_mobile_number","count":len(set(phone_matches)),"masked":[_masked_phone(x) for x in sorted(set(phone_matches))[:5]]})
        findings.append("An Indian mobile-number pattern is present. This app does not identify its owner or verify whether it is reported as fraudulent.")
    urls=re.findall(r"(?:https?://|www\.)\S+",value,flags=re.IGNORECASE)
    if urls:
        findings.append("The message contains a link. Check its destination separately before opening it."); score+=15
    score=min(score,100); risk=_risk(score)
    if not findings: findings.append("No common scam phrases were detected. This does not prove the sender or message is genuine.")
    return {"kind":"message","risk":risk,"score":score,"title":{"high":"High risk indicators found","suspicious":"Some warning signs found","low":"No common scam patterns detected"}[risk],"summary":"Message analysis looks for common pressure tactics. It cannot authenticate a sender or verify an identifier.","findings":findings,"indicators":indicators,"checked_value":value[:180]+("…" if len(value)>180 else "")}


def analyze_identifier(identifier: str) -> dict:
    """Check identifier shape only; no owner or fraud-report lookup is performed."""
    value = identifier.strip()
    if not value or len(value) > 128:
        raise ValueError("Enter a phone number or UPI ID.")

    phone = re.sub(r"[\s()-]", "", value)
    if phone.startswith("+91"):
        phone = phone[3:]
    elif phone.startswith("91") and len(phone) == 12:
        phone = phone[2:]

    if re.fullmatch(r"[6-9]\d{9}", phone):
        masked = "******" + phone[-4:]
        return {
            "kind": "identifier", "risk": "low", "score": 0,
            "title": "Indian mobile number format recognised",
            "summary": "Only the number format was checked. Its owner and fraud-report status were not verified.",
            "findings": ["This looks like a valid Indian mobile-number format.",
                         "SCAMSHIELD did not contact the number or query a fraud-report database."],
            "details": {"type": "phone", "masked_value": masked, "reputation_checked": False},
        }

    match = re.fullmatch(r"([A-Za-z0-9._-]{2,})@([A-Za-z0-9.-]{2,})", value)
    if match:
        handle = match.group(2).lower()
        return {
            "kind": "identifier", "risk": "low", "score": 0,
            "title": "UPI ID format recognised",
            "summary": "A UPI-like format is not proof that the recipient is genuine or fraudulent.",
            "findings": ["This looks like a UPI ID.",
                         "Verify the recipient name inside your trusted payment app before approving a payment.",
                         "No bank or fraud-report database was queried."],
            "details": {"type": "upi", "masked_value": "***@" + handle, "reputation_checked": False},
        }

    raise ValueError("Enter a 10-digit Indian mobile number or a UPI ID such as name@bank.")


def analyze_email(sender: str, reply_to: str, subject: str, body: str,
                  authentication_results: str = "", language: str = "en") -> dict:
    """Inspect supplied email fields and body for phishing indicators."""
    from email.utils import parseaddr

    fields = [sender.strip(), reply_to.strip(), subject.strip(), body.strip(), authentication_results.strip()]
    if not any(fields):
        raise ValueError("Enter at least an email sender, subject or message body.")
    if len(body) > 10000 or len(subject) > 500 or len(sender) > 320 or len(reply_to) > 320:
        raise ValueError("Email content exceeds the supported size.")

    score = 0
    findings: list[str] = []
    sender_name, sender_address = parseaddr(sender)
    _, reply_address = parseaddr(reply_to)
    sender_domain = sender_address.rsplit("@", 1)[-1].lower() if "@" in sender_address else ""
    reply_domain = reply_address.rsplit("@", 1)[-1].lower() if "@" in reply_address else ""

    if sender and (not sender_address or "@" not in sender_address):
        score += 15
        findings.append("The supplied sender field does not contain a clearly parseable email address.")
    if reply_address and sender_domain and reply_domain and sender_domain != reply_domain:
        score += 25
        findings.append("The Reply-To domain differs from the sender domain. Verify the sender independently.")

    brand_domains = {
        "sbi": ("sbi.co.in", "onlinesbi.sbi"),
        "hdfc": ("hdfcbank.com",), "icici": ("icicibank.com",),
        "axis": ("axisbank.com",), "paytm": ("paytm.com",),
        "phonepe": ("phonepe.com",), "amazon": ("amazon.in", "amazon.com"),
        "microsoft": ("microsoft.com",), "google": ("google.com",), "apple": ("apple.com",),
    }
    display = sender_name.lower()
    for brand, domains in brand_domains.items():
        if brand in display and sender_domain and not any(
            sender_domain == domain or sender_domain.endswith("." + domain) for domain in domains
        ):
            score += 25
            findings.append("The sender display name mentions " + brand.upper() +
                            " but the sender domain does not match a known official domain.")
            break

    auth = authentication_results.lower()
    for mechanism in ("spf", "dkim", "dmarc"):
        if re.search(r"\b" + mechanism + r"\s*=\s*fail\b", auth):
            score += 25
            findings.append("The supplied authentication results report " + mechanism.upper() + " failure.")
    if re.search(r"\b(spf|dkim|dmarc)\s*=\s*(none|neutral|softfail)\b", auth):
        score += 8
        findings.append("The supplied email authentication results are incomplete or inconclusive.")

    body_result = analyze_message((subject + "\n" + body).strip(), language)
    if body_result["risk"] != "low":
        findings.extend("Message content: " + item for item in body_result["findings"])
        score += min(45, body_result["score"] // 2)

    score = min(100, score)
    risk = _risk(score)
    if not findings:
        findings.append("No common email warning signals were found in the fields supplied.")
        findings.append("SCAMSHIELD did not verify the sender with the mail provider or inspect original email headers.")
    return {
        "kind": "email", "risk": risk, "score": score,
        "title": {"high": "High-risk email indicators found",
                  "suspicious": "Email needs manual verification",
                  "low": "No common email warning signals found"}[risk],
        "summary": "This analysis uses the email fields supplied by you. It cannot authenticate the sender or prove that an email is genuine.",
        "findings": findings,
        "details": {"sender_domain": sender_domain or "not provided",
                    "reply_to_domain": reply_domain or "not provided",
                    "authentication_results_provided": bool(auth)},
    }
