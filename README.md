cat > README.md << 'EOF'
# Task 2: Analyze a Phishing Email Sample

Cyber Security Internship - Elevate Labs

## Objective
Identify phishing characteristics in a suspicious email sample.

## Environment
- Kali Linux
- Python 3 (standard library only)
- Online header analyzer: MXToolbox / Google Admin Toolbox Messageheader

## Files
- sample_phishing_email.eml - fictional phishing email (reserved .example domains, safe)
- analyze_email.py - script that parses the email and lists phishing indicators
- analysis_output.txt - output of the script
- Phishing_Analysis_Report.md - final report with indicators and interview answers
- screenshots/ - terminal output and header analyzer screenshots

## How I did it
1. Created a sample phishing email and saved it as .eml.
2. Examined the sender address, Reply-To and Return-Path for spoofing.
3. Checked headers (SPF, DKIM, DMARC, Received chain) manually and with an online analyzer.
4. Identified the suspicious link (mismatched URL) and attachment (.pdf.exe).
5. Looked for urgent language, sensitive-data requests, generic greeting and typos.
6. Summarized everything in Phishing_Analysis_Report.md.

## Run it on Kali

    cat sample_phishing_email.eml
    python3 analyze_email.py sample_phishing_email.eml

The script only parses text. It never opens links or attachments.

## Result
17 phishing indicators found. Verdict: HIGH RISK - Phishing.

## Key Concepts
Phishing, email spoofing, header analysis, social engineering, threat detection
EOF
ls README.md
cat > Phishing_Analysis_Report.md << 'EOF'
# Phishing Email Analysis Report

**Task 2 - Cyber Security Internship (Elevate Labs)**
**Sample analyzed:** `sample_phishing_email.eml` (fictional sample, reserved `.example` domains)
**Environment:** Kali Linux
**Verdict:** HIGH RISK - Phishing (17 indicators found)

## 1. Sender Address Spoofing

| Field | Value | Finding |
|---|---|---|
| Display name | SecureBank Support | Impersonates a bank's support team |
| From | support@securebank-alerts.example | Look-alike domain instead of the real securebank.example |
| Reply-To | helpdesk.recovery@free-mailbox.example | Replies go to a free mailbox, not the bank |
| Return-Path | bounce@mailer-x9.suspicious-host.example | Third-party bulk mail server |

## 2. Email Header Discrepancies

- SPF = fail: sending IP 203.0.113.45 is not authorized for the sender's domain.
- DKIM = none: message is not cryptographically signed.
- DMARC = fail: header.from (securebank.example) does not align with the actual sending domain.
- Received chain: originating hop shows host as "unknown" (no reverse DNS).
- X-Mailer: PHPMailer 5.2.1 - outdated bulk-mailing library common in mass phishing.

## 3. Suspicious Links

| Visible text | Real destination (href) |
|---|---|
| https://www.securebank.example/account/verify | http://securebank-login-verify.example/secure/login.php?id=88213 |

- Mismatched URL (displayed text differs from the real link).
- Plain HTTP (no encryption) on a login page.
- Different domain with credential keywords (login, verify, secure).
- Unique id= parameter, used to track which victim clicked.

## 4. Suspicious Attachment

- Account_Statement.pdf.exe: double extension. Looks like a PDF but is a Windows executable, likely malware.

## 5. Urgent / Threatening Language

- Subject: "URGENT!! ... SUSPENDED in 24 hrs"
- Body: "permanently suspended within 24 hours", "legal action", "loss of all funds"
- Purpose: create panic so the victim acts without thinking.

## 6. Requests for Sensitive Information

- Asks for username, password, card number and OTP. A legitimate bank never does this by email.

## 7. Generic Greeting

- "Dear Valued Customer" instead of the recipient's name.

## 8. Spelling and Grammar Errors

- "unusual activity on you account"
- "verify your identity immediatly"
- "Thank you for you cooperation"

## Recommended Actions

1. Do not click links or open attachments.
2. Report it to the IT/security team or use the "Report phishing" option.
3. Delete the email and block the sender.
4. If credentials were entered: change the password, enable MFA, contact the bank.
5. Verify through the official website or phone number, never via email contents.

EOF

cat >> Phishing_Analysis_Report.md << 'EOF'
## Interview Questions - Answers

**1. What is phishing?**
A social-engineering attack where an attacker impersonates a trusted entity (bank, company, colleague) by email, SMS or call to trick victims into revealing credentials or financial data, or installing malware.

**2. How to identify a phishing email?**
Look for a mismatched or look-alike sender domain, failed SPF/DKIM/DMARC, urgent or threatening tone, generic greeting, mismatched links (hover to check), unexpected attachments, requests for sensitive data, and spelling errors.

**3. What is email spoofing?**
Forging sender information (From, Reply-To, Return-Path) so an email appears to come from a trusted source. SMTP does not authenticate the From address itself, which is why SPF, DKIM and DMARC exist.

**4. Why are phishing emails dangerous?**
They lead to credential theft, financial fraud, malware or ransomware infection, business email compromise and data breaches. They exploit people rather than software.

**5. How can you verify the sender's authenticity?**
Inspect full headers (SPF/DKIM/DMARC, Received chain), compare the domain with the official one, check Reply-To and Return-Path, and contact the sender through a separately known channel.

**6. What tools can analyze email headers?**
Google Admin Toolbox Messageheader, MXToolbox Email Header Analyzer, Microsoft Message Header Analyzer. On Kali: cat/grep on the .eml, Python's email module (used here), and dig/whois for domain lookups.

**7. What actions should be taken on suspected phishing emails?**
Do not click or download; report to IT/security; use the report-phishing button; delete and block; if interacted with, change passwords, enable MFA, scan the device and notify the affected organization.

**8. How do attackers use social engineering in phishing?**
They exploit urgency, fear, authority, curiosity and greed: fake deadlines, threats of account closure, impersonating banks or executives, and personalised details (spear phishing), so victims act before verifying.
EOF
ls -la
