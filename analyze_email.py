#!/usr/bin/env python3
"""Phishing Email Analyzer (educational, offline, read-only).
Usage: python3 analyze_email.py sample_phishing_email.eml
It only PARSES the file. It never opens links or attachments."""
import re, sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

URGENT_WORDS = ["urgent", "immediately", "immediatly", "suspended", "within 24 hours",
    "action required", "legal action", "verify now", "final notice", "act now",
    "failure to", "permanently"]
SENSITIVE_WORDS = ["password", "otp", "card number", "ssn", "pin", "username"]
DANGEROUS_EXT = (".exe", ".scr", ".bat", ".js", ".vbs", ".zip", ".iso", ".docm", ".xlsm")
COMMON_TYPOS = ["you account", "immediatly", "you cooperation", "recieve", "acount"]

class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []
    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href"); self._text = []
    def handle_data(self, data):
        if self._href is not None: self._text.append(data)
    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip())); self._href = None

def domain_of(s):
    m = re.search(r"@([\w.-]+)", s) or re.search(r"https?://([\w.-]+)", s)
    return m.group(1).lower() if m else ""

def main(path):
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    findings = []
    flag = lambda c, d: findings.append((c, d))
    print("=" * 60); print("PHISHING EMAIL ANALYSIS:", path); print("=" * 60)

    name, from_addr = parseaddr(msg["From"] or "")
    _, reply_to = parseaddr(msg["Reply-To"] or "")
    _, return_path = parseaddr(msg["Return-Path"] or "")
    print(f"\n[Sender]\n From        : {msg['From']}\n Reply-To    : {msg['Reply-To']}\n Return-Path : {msg['Return-Path']}")
    from_dom = domain_of(from_addr)
    if reply_to and domain_of(reply_to) != from_dom:
        flag("Spoofing", f"Reply-To domain ({domain_of(reply_to)}) differs from From domain ({from_dom})")
    if return_path and domain_of(return_path) != from_dom:
        flag("Spoofing", f"Return-Path domain ({domain_of(return_path)}) differs from From domain ({from_dom})")
    if re.search(r"bank|support|secure|paypal|amazon|microsoft", name, re.I) and \
       re.search(r"alerts|verify|secure-|-login|support-", from_dom):
        flag("Spoofing", f"Display name '{name}' paired with look-alike domain '{from_dom}'")

    auth = str(msg["Authentication-Results"] or "")
    print(f"\n[Authentication-Results]\n {auth}")
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(mech + r"=(\w+)", auth, re.I)
        if m and m.group(1).lower() in ("fail", "none", "softfail"):
            flag("Header", f"{mech.upper()} result = {m.group(1).upper()}")
    hops = msg.get_all("Received") or []
    print(f"\n[Received hops] {len(hops)}")
    for h in hops: print("  -", " ".join(str(h).split())[:110])
    if any("unknown" in str(h).lower() for h in hops):
        flag("Header", "Received header shows an 'unknown' (no reverse DNS) originating host")
    mailer = msg["X-Mailer"]
    if mailer and re.search(r"phpmailer", mailer, re.I):
        flag("Header", f"Bulk mailer library in X-Mailer: {mailer}")

    subject = msg["Subject"] or ""
    bp = msg.get_body(preferencelist=("html", "plain"))
    body = bp.get_content() if bp else ""
    plain = re.sub(r"<[^>]+>", " ", body)
    text = (subject + " " + plain).lower()
    hits = sorted({w for w in URGENT_WORDS if w in text})
    if hits: flag("Social engineering", "Urgent/threatening language: " + ", ".join(hits))
    if re.search(r"[A-Z]{4,}", subject) or "!!" in subject:
        flag("Social engineering", "Excessive capitals / exclamation marks in subject")
    if re.search(r"dear (valued )?(customer|user|member)", text):
        flag("Social engineering", "Generic greeting instead of the recipient's name")
    sens = sorted({w for w in SENSITIVE_WORDS if w in text})
    if sens: flag("Social engineering", "Requests sensitive data: " + ", ".join(sens))

    lp = LinkParser(); lp.feed(body)
    print("\n[Links]")
    for href, shown in lp.links:
        print(f" href : {href}\n text : {shown}")
        if domain_of(shown) and domain_of(href) != domain_of(shown):
            flag("Link", f"Mismatched URL: shows '{shown}' but goes to '{href}'")
        if href.startswith("http://"): flag("Link", f"Non-HTTPS link: {href}")
        if re.search(r"login|verify|secure|account", href, re.I) and domain_of(href) != from_dom:
            flag("Link", f"Credential-style URL on a different domain: {domain_of(href)}")

    names = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]
    names += re.findall(r"[\w\-]+\.(?:pdf|docx?|xlsx?|zip|jpg|png|txt)\.(?:exe|scr|bat|js|vbs|zip)\b", plain, re.I)
    names += re.findall(r"(?<![\w.\-])[\w\-]+\.(?:exe|scr|bat|vbs|iso|docm|xlsm)\b", plain, re.I)
    print("\n[Attachments mentioned]", names or "none")
    for n in set(names):
        if n.lower().endswith(DANGEROUS_EXT):
            flag("Attachment", f"Dangerous / double extension: {n}")

    typos = [t for t in COMMON_TYPOS if t in text]
    if typos: flag("Language", "Spelling/grammar errors: " + ", ".join(typos))

    print("\n" + "=" * 60); print(f"INDICATORS FOUND: {len(findings)}"); print("=" * 60)
    for i, (c, d) in enumerate(findings, 1): print(f"{i:2}. [{c}] {d}")
    s = len(findings)
    print(f"\nVERDICT: {'HIGH RISK - PHISHING' if s >= 8 else 'SUSPICIOUS' if s >= 4 else 'LOW RISK'} ({s} indicators)")

if __name__ == "__main__":
    if len(sys.argv) != 2: sys.exit("Usage: python3 analyze_email.py <email.eml>")
    main(sys.argv[1])
