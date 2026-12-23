"""Explainable scam-signal analysis. User-supplied URLs are never fetched."""
from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlsplit

URL_SHORTENERS={"bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","rb.gy","shorturl.at","ow.ly","tiny.cc","buff.ly"}
SUSPICIOUS_TERMS={"verify","verification","kyc","urgent","suspend","blocked","claim","prize","winner","refund","payment","bank","update","free","gift","reward","otp","password","wallet","login"}
MESSAGE_PATTERNS=[
(r"\b(otp|one.?time password)\b","OTP mentioned: never share an OTP with another person."),
(r"\b(urgent|immediately|within \d+ hours?|act now|last chance)\b","Uses urgency or pressure to make you act quickly."),
(r"\b(kyc|account.{0,25}(block|suspend)|blocked|suspended|बंद|ब्?लॉक)\b","Threatens account restriction or asks for KYC/account verification."),
(r"\b(prize|lottery|winner|won|gift card|free reward|इनाम|लॉटरी)\b","Uses a prize or reward claim, a common social-engineering lure."),
(r"\b(click|tap|open)\b.{0,40}\b(link|here|below)\b","Urges you to open a link."),
(r"\b(send|pay|transfer)\b.{0,40}\b(money|fee|rupees?|inr|upi|रुपये|पैसे)\b","Asks for a payment or money transfer."),
(r"\b(refund|cashback|रिफंड|कैशबैक)\b","Mentions a refund or cashback that may be used as bait."),
(r"\b(collect request|request money|approve payment|upi pin|pin to receive)\b","Mentions a UPI collect/payment approval flow. Never enter your UPI PIN to receive money."),
(r"\b(share|send|tell me)\b.{0,30}\b(otp|pin|password)\b","Requests confidential authentication information."),
]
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
def analyze_message(message:str)->dict:
    value=message.strip()
    if not value or len(value)>5000: raise ValueError("Enter a message between 1 and 5000 characters.")
    findings=[]; score=0
    for pattern,explanation in MESSAGE_PATTERNS:
        if re.search(pattern,value,flags=re.IGNORECASE):
            findings.append(explanation)
            score+=35 if "UPI collect/payment" in explanation else 22 if len(findings)<=2 else 12
    urls=re.findall(r"(?:https?://|www\.)\S+",value,flags=re.IGNORECASE)
    if urls: findings.append("The message contains a link. Check its destination separately before opening it."); score+=15
    score=min(score,100); risk=_risk(score)
    if not findings: findings.append("No common scam phrases were detected. This does not prove the sender or message is genuine.")
    return {"kind":"message","risk":risk,"score":score,"title":{"high":"High risk indicators found","suspicious":"Some warning signs found","low":"No common scam patterns detected"}[risk],"summary":"Message analysis looks for common pressure tactics. It cannot authenticate the sender.","findings":findings,"checked_value":value[:180]+("…" if len(value)>180 else "")}
