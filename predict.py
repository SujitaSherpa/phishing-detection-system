import re
import os
import json
import pickle
import warnings
import sys
from pathlib import Path
from email.utils import parseaddr
from urllib.parse import urlparse

import pandas as pd
import numpy as np
from dotenv import dotenv_values
from tensorflow.keras.models import load_model  # type: ignore
from tensorflow.keras.preprocessing.sequence import pad_sequences  # type: ignore

try:
    from src.virustotal_scanner import VirusTotalScanner
except ImportError:
    from virustotal_scanner import VirusTotalScanner

# add parent directory to path for local imports
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from email_system.emails_db_handler import EmailDatabaseHandler
except ImportError:
    try:
        from email_system.emails_db_handler import EmailDatabaseHandler
    except ImportError:
        EmailDatabaseHandler = None
        print("Warning: EmailDatabaseHandler not found")

warnings.filterwarnings("ignore")

# load environment variables from .env
env_path = Path(__file__).resolve().parent.parent / ".env"
env_vars = dotenv_values(env_path)


class PhishingDetector:
    def __init__(self, models_folder="models", virustotal_api_key=None):
        self.models_folder = models_folder

        model_path = os.path.join(models_folder, "hybrid_semi_supervised_model.keras")
        metadata_path = os.path.join(models_folder, "metadata.json")

        self.model = load_model(model_path)

        with open(os.path.join(models_folder, "tokenizer_comprehensive.pkl"), "rb") as f:
            self.tokenizer_comprehensive = pickle.load(f)
        with open(os.path.join(models_folder, "tokenizer_body.pkl"), "rb") as f:
            self.tokenizer_body = pickle.load(f)
        with open(os.path.join(models_folder, "tokenizer_char_subject.pkl"), "rb") as f:
            self.tokenizer_char_subject = pickle.load(f)
        with open(os.path.join(models_folder, "tokenizer_char_body.pkl"), "rb") as f:
            self.tokenizer_char_body = pickle.load(f)

        with open(metadata_path, "r", encoding="utf-8") as f:
            self.metadata = json.load(f)

        # Less aggressive thresholds to reduce false positives
        self.threshold = 0.62
        self.review_threshold = 0.85
        self.block_threshold = 0.95

        max_lengths = self.metadata.get("max_lengths", {})
        self.maxlen_comp = max_lengths.get("comprehensive_word", 300)
        self.maxlen_body = max_lengths.get("body_word", 200)
        self.maxlen_char_subject = max_lengths.get("subject_char", 200)
        self.maxlen_char_body = max_lengths.get("body_char", 500)

        # trusted domains from .env (comma-separated)
        self.trusted_sender_domains = set(
            d.strip().lower() for d in (env_vars.get("TRUSTED_SENDER_DOMAINS", "") or "").split(",") if d.strip()
        )
        self.trusted_link_domains = set(
            d.strip().lower() for d in (env_vars.get("TRUSTED_LINK_DOMAINS", "") or "").split(",") if d.strip()
        )

        # fallback defaults if env not set
        if not self.trusted_sender_domains:
            self.trusted_sender_domains = {
                # Google
                "accounts.google.com",
                "google.com",
                "gmail.com",
                # Microsoft
                "microsoft.com",
                "account.microsoft.com",
                "microsoftonline.com",
                # Apple
                "apple.com",
                "icloud.com",
                # Amazon
                "amazon.com",
                "amazon.co.uk",
                "ses.amazonaws.com",
                # Other major platforms
                "paypal.com",
                "github.com",
                "linkedin.com",
                "twitter.com",
                "x.com",
                "facebook.com",
                "instagram.com",
                "netflix.com",
                "dropbox.com",
                "zoom.us",
                "slack.com",
                "spotify.com",
                "adobe.com",
                "yahoo.com",
                "ebay.com",
            }

        if not self.trusted_link_domains:
            self.trusted_link_domains = {
                # Google
                "accounts.google.com",
                "myaccount.google.com",
                "google.com",
                "c.gle",
                "goo.gl",
                "mail.google.com",
                "drive.google.com",
                "docs.google.com",
                # Microsoft
                "account.microsoft.com",
                "login.microsoftonline.com",
                "microsoft.com",
                "microsoftonline.com",
                "office.com",
                "outlook.com",
                "live.com",
                # Apple
                "apple.com",
                "appleid.apple.com",
                "icloud.com",
                # Amazon
                "amazon.com",
                "amazon.co.uk",
                "aws.amazon.com",
                # Other major platforms
                "paypal.com",
                "github.com",
                "linkedin.com",
                "twitter.com",
                "x.com",
                "facebook.com",
                "instagram.com",
                "netflix.com",
                "dropbox.com",
                "zoom.us",
                "slack.com",
                "spotify.com",
                "adobe.com",
                "yahoo.com",
                "ebay.com",
            }

        self.confirmation_patterns = [
            "confirm your email",
            "verify your email",
            "email verification",
            "activate your account",
            "account activation",
            "complete your registration",
            "confirm your account",
            "verify your account",
            "new sign-in to your account",
            "security alert",
        ]

        print("Initializing VirusTotal scanner...")
        self.vt_scanner = VirusTotalScanner(virustotal_api_key)

        print("Initializing database handler...")
        if EmailDatabaseHandler:
            self.db_handler = EmailDatabaseHandler("emails.db")
        else:
            self.db_handler = None
            print("Warning: Database handler not available")

    def clean_text(self, text):
        if pd.isna(text):
            return ""
        return str(text).lower().strip()

    def get_email_stats(self, text):
        words = text.split()
        return {
            "length": len(text),
            "word_count": len(words),
            "line_count": len(text.split("\n")),
            "avg_word_length": float(np.mean([len(w) for w in words])) if words else 0.0,
        }

    def _extract_domain_from_email(self, email_addr):
        if not email_addr:
            return ""
        parsed_email = parseaddr(str(email_addr))[1].lower().strip()
        if "@" not in parsed_email:
            return ""
        return parsed_email.split("@", 1)[1].strip()

    def _is_domain_trusted(self, domain, trusted_domains):
        d = self._normalize_host(domain)
        if not d:
            return False
        return any(d == t or d.endswith("." + t) for t in trusted_domains)

    def _normalize_host(self, host):
        h = (host or "").lower().strip()
        if ":" in h:
            h = h.split(":", 1)[0]
        if h.startswith("www."):
            h = h[4:]
        return h

    def _extract_url_hosts(self, text):
        url_pattern = r"http[s]?://[^\s<>\"']+"
        hosts = set()
        for u in re.findall(url_pattern, text or ""):
            try:
                p = urlparse(u)
                if p.netloc:
                    hosts.add(self._normalize_host(p.netloc))
            except Exception:
                continue
        return hosts

    def _is_trusted_sender(self, from_addr):
        sender_domain = self._normalize_host(self._extract_domain_from_email(from_addr))
        return self._is_domain_trusted(sender_domain, self.trusted_sender_domains)

    def _has_trusted_link_domain(self, body):
        hosts = self._extract_url_hosts(body)
        return any(self._is_domain_trusted(h, self.trusted_link_domains) for h in hosts)

    def _parse_auth_results(self, auth_results):
        if not auth_results:
            return {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}
        lower = auth_results.lower()

        def _extract(key):
            m = re.search(rf"{key}\s*=\s*(pass|fail|neutral|none|softfail|temperror|permerror)", lower)
            return m.group(1) if m else "unknown"

        return {"spf": _extract("spf"), "dkim": _extract("dkim"), "dmarc": _extract("dmarc")}

    def _auth_is_strong(self, auth_results):
        spf = auth_results.get("spf")
        dkim = auth_results.get("dkim")
        dmarc = auth_results.get("dmarc")
        return dmarc == "pass" and (spf == "pass" or dkim == "pass")

    # --- typosquatting detection ---
    def _levenshtein(self, a, b):
        if a == b:
            return 0
        if len(a) == 0:
            return len(b)
        if len(b) == 0:
            return len(a)
        v0 = list(range(len(b) + 1))
        v1 = [0] * (len(b) + 1)
        for i in range(len(a)):
            v1[0] = i + 1
            for j in range(len(b)):
                cost = 0 if a[i] == b[j] else 1
                v1[j + 1] = min(v1[j] + 1, v0[j + 1] + 1, v0[j] + cost)
            v0, v1 = v1, v0
        return v0[len(b)]

    def _normalize_for_typosquat(self, s):
        """Normalize common character substitutions used in typosquatting attacks."""
        return (
            s.replace("0", "o")   # g00gle -> google
             .replace("1", "l")   # paypa1 -> paypal
             .replace("3", "e")   # faceb3ok -> facebook
             .replace("4", "a")   # p4ypal -> paypal
             .replace("5", "s")   # micro5oft -> microsoft
             .replace("6", "g")   # 6oogle -> google
             .replace("8", "b")   # 8ank -> bank
             .replace("@", "a")   # p@ypal -> paypal
             .replace("vv", "w")  # vvindows -> windows
             .replace("rn", "m")  # rnicrosoft -> microsoft (classic!)
        )

    def _looks_like_typosquat(self, domain):
        if not domain:
            return False, ""

        # if domain is a subdomain of a trusted domain, do NOT flag
        for trusted in (self.trusted_sender_domains | self.trusted_link_domains):
            if domain == trusted or domain.endswith("." + trusted):
                return False, ""

        parts = domain.split(".")
        base = ".".join(parts[-2:]) if len(parts) >= 2 else domain

        for trusted in (self.trusted_sender_domains | self.trusted_link_domains):
            t_parts = trusted.split(".")
            t_base = ".".join(t_parts[-2:]) if len(t_parts) >= 2 else trusted

            # Check 1: Levenshtein distance (catches missing/swapped/extra letters)
            # e.g. "micosoft.com" vs "microsoft.com" (distance 1)
            dist = self._levenshtein(base, t_base)
            if dist <= 2:
                return True, trusted

            # Check 2: Number/character substitution normalization
            # e.g. "rnicrosoft.com" -> "microsoft.com", "g00gle.com" -> "google.com"
            if self._normalize_for_typosquat(base) == self._normalize_for_typosquat(t_base):
                return True, trusted

            # Check 3: Hyphen insertion tricks
            # e.g. "micro-soft.com", "pay-pal.com"
            if base.replace("-", "") == t_base.replace("-", ""):
                return True, trusted

            # Check 4: TLD swap with same base
            # e.g. "microsoft.net", "paypal.org" — same name, different TLD
            base_name = base.split(".")[0] if "." in base else base
            t_name = t_base.split(".")[0] if "." in t_base else t_base
            if base_name == t_name and base != t_base:
                return True, trusted

            # Check 5: Extra word appended (support, secure, login, verify)
            # e.g. "microsoft-support.com", "paypal-secure.com"
            suspicious_words = ["support", "secure", "login", "verify", "account",
                                 "update", "help", "service", "online", "official",
                                 "billing", "alert", "confirm", "access", "portal"]
            for word in suspicious_words:
                cleaned = base.replace(f"-{word}", "").replace(f"{word}-", "")
                if cleaned == t_base:
                    return True, trusted

        return False, ""

    def detect_typosquatting(self, from_addr, body):
        suspects = []
        sender_domain = self._normalize_host(self._extract_domain_from_email(from_addr))
        sender_sus, sender_target = self._looks_like_typosquat(sender_domain)
        if sender_sus:
            suspects.append(f"sender:{sender_domain}~{sender_target}")

        for host in self._extract_url_hosts(body):
            sus, target = self._looks_like_typosquat(host)
            if sus:
                suspects.append(f"url:{host}~{target}")

        return suspects

    def extract_hard_indicators(self, text):
        indicators = []

        critical_pattern = (
            r"(?:https?://[^\s<>\"']+/(?:[^\s<>\"']+)\.(?:exe|bat|cmd|scr|msi|vbs|ps1)(?:\?[^\s<>\"']*)?\b|"
            r"\b(?:download|open|run|install|attachment)\b.{0,40}\b[\w-]+\.(?:exe|bat|cmd|scr|msi|vbs|ps1)\b)"
        )
        critical_matches = re.findall(critical_pattern, text or "", re.IGNORECASE)
        if critical_matches:
            indicators.append({
                "type": "dangerous_executable_or_script",
                "found": True,
                "count": len(critical_matches),
                "details": critical_matches,
                "risk": "CRITICAL",
                "description": "Suspicious executable or script file reference detected",
            })

        high_pattern = (
            r"(?:https?://[^\s<>\"']+/(?:[^\s<>\"']+)\.(?:docm|xlsm|pptm|html|htm|js|sh|py)(?:\?[^\s<>\"']*)?\b|"
            r"\b(?:download|open|attachment)\b.{0,40}\b[\w-]+\.(?:docm|xlsm|pptm|html|htm|js|sh|py)\b)"
        )
        high_matches = re.findall(high_pattern, text or "", re.IGNORECASE)
        if high_matches:
            indicators.append({
                "type": "macro_or_html_file",
                "found": True,
                "count": len(high_matches),
                "details": high_matches,
                "risk": "HIGH",
                "description": "Suspicious macro-enabled or HTML file reference detected",
            })

        medium_pattern = (
            r"(?:https?://[^\s<>\"']+/(?:[^\s<>\"']+)\.(?:zip|rar|7z)(?:\?[^\s<>\"']*)?\b|"
            r"\b(?:download|open|attachment)\b.{0,40}\b[\w-]+\.(?:zip|rar|7z)\b)"
        )
        medium_matches = re.findall(medium_pattern, text or "", re.IGNORECASE)
        if medium_matches:
            indicators.append({
                "type": "archive_file",
                "found": True,
                "count": len(medium_matches),
                "details": medium_matches,
                "risk": "MEDIUM",
                "description": "Compressed archive file reference detected",
            })

        has_form = bool(re.search(r"<form|<input|<button", text or "", re.IGNORECASE))
        if has_form:
            indicators.append({
                "type": "html_form",
                "found": True,
                "risk": "HIGH",
                "description": "Embedded HTML form detected",
            })

        return indicators

    def _strip_trusted_urls(self, text):
        """Remove URLs whose host is in trusted_link_domains before VT scanning.
        This avoids wasting API calls and prevents false positives on known-good domains."""
        url_pattern = r"http[s]?://[^\s<>\"']+"
        def _replace(match):
            url = match.group(0)
            try:
                host = self._normalize_host(urlparse(url).netloc)
                if self._is_domain_trusted(host, self.trusted_link_domains):
                    return ""  # drop the URL from the text sent to VT
            except Exception:
                pass
            return url
        return re.sub(url_pattern, _replace, text or "")

    def scan_urls_virustotal(self, text):
        # Strip trusted URLs so VT never scans google.com, c.gle, microsoft.com etc.
        filtered_text = self._strip_trusted_urls(text or "")
        return self.vt_scanner.scan_urls(filtered_text)

    def get_soft_signal_score(self, subject, body, from_addr="", reply_to=""):
        score = 0.0
        subject_lower = (subject or "").lower()
        body_lower = (body or "").lower()
        from_lower = (from_addr or "").lower()
        reply_lower = (reply_to or "").lower()

        verify_terms = ["verify", "confirm", "activation", "activate", "validate"]
        click_terms = ["click here", "click below", "open link", "visit link", "log in here"]
        urgency_terms = ["urgent", "immediately", "asap", "limited time", "act now"]
        credential_terms = ["password", "login", "credential"]

        verify_found = any(t in subject_lower or t in body_lower for t in verify_terms)
        click_found = any(t in body_lower for t in click_terms)
        urgency_found = any(t in subject_lower or t in body_lower for t in urgency_terms)
        credential_found = any(t in body_lower for t in credential_terms)

        reply_mismatch = bool(reply_lower and from_lower and reply_lower != from_lower)

        suspicious_sender_terms = ["support", "security", "admin", "billing", "noreply", "no-reply"]
        sender_hits = sum(1 for w in suspicious_sender_terms if w in from_lower)
        sender_suspicious = sender_hits >= 2

        strong_signals = 0
        strong_signals += 1 if reply_mismatch else 0
        strong_signals += 1 if sender_suspicious else 0
        strong_signals += 1 if (urgency_found and credential_found) else 0

        if verify_found and click_found and strong_signals >= 1:
            score += 0.03
        if reply_mismatch:
            score += 0.04
        if sender_suspicious:
            score += 0.02

        return min(score, 0.08)

    def analyze_model_prediction(self, probability, subject, body, from_addr="", to_addr="", reply_to=""):
        analysis = []

        if probability >= 0.9:
            analysis.append({
                "aspect": "Model Confidence",
                "finding": f"Very high phishing probability ({probability * 100:.1f}%)",
                "interpretation": "The email strongly matches phishing-like patterns learned during training.",
            })
        elif probability >= 0.7:
            analysis.append({
                "aspect": "Model Confidence",
                "finding": f"High phishing probability ({probability * 100:.1f}%)",
                "interpretation": "The email looks suspicious and should be reviewed carefully.",
            })
        elif probability >= 0.5:
            analysis.append({
                "aspect": "Model Confidence",
                "finding": f"Moderate phishing probability ({probability * 100:.1f}%)",
                "interpretation": "The email contains a mix of legitimate and suspicious patterns.",
            })
        elif probability >= 0.3:
            analysis.append({
                "aspect": "Model Confidence",
                "finding": f"Low phishing probability ({probability * 100:.1f}%)",
                "interpretation": "The email is likely legitimate but has a few weak suspicious cues.",
            })
        else:
            analysis.append({
                "aspect": "Model Confidence",
                "finding": f"Very low phishing probability ({probability * 100:.1f}%)",
                "interpretation": "The email strongly appears to be legitimate.",
            })

        subject_lower = (subject or "").lower()
        body_lower = (body or "").lower()
        from_lower = (from_addr or "").lower()
        reply_lower = (reply_to or "").lower()

        urgency_words = ["urgent", "immediately", "asap", "action required", "suspended", "limited time"]
        urgent_count = sum(1 for w in urgency_words if w in subject_lower)
        if urgent_count > 0:
            analysis.append({
                "aspect": "Subject Line",
                "finding": f"Urgency language detected ({urgent_count} phrase(s))",
                "interpretation": "Urgency can be suspicious, but it can also appear in real security alerts.",
            })

        suspicious_sender_terms = ["support", "security", "admin", "billing", "noreply", "no-reply"]
        sender_hits = sum(1 for w in suspicious_sender_terms if w in from_lower)
        if sender_hits > 0:
            analysis.append({
                "aspect": "Sender Information",
                "finding": f"Sender contains service-style keywords ({sender_hits} match(es))",
                "interpretation": "This can be legitimate for vendors, but is also used by phishers.",
            })

        if reply_lower and from_lower and reply_lower != from_lower:
            analysis.append({
                "aspect": "Reply-To",
                "finding": "Reply-to address differs from sender",
                "interpretation": "This can be suspicious because replies may go to a different mailbox.",
            })

        if "click" in body_lower and "here" in body_lower:
            analysis.append({
                "aspect": "Body Content",
                "finding": "Call-to-action with clickable wording",
                "interpretation": "Common in real vendor emails and also in phishing emails.",
            })

        if ("verify" in body_lower or "confirm" in body_lower or "verify" in subject_lower or "confirm" in subject_lower):
            analysis.append({
                "aspect": "Body Content",
                "finding": "Verification or confirmation request detected",
                "interpretation": "This is common in real account emails and should be judged with sender and link checks.",
            })

        if "password" in body_lower or "login" in body_lower or "account" in body_lower:
            analysis.append({
                "aspect": "Body Content",
                "finding": "Account or login language detected",
                "interpretation": "Common in security alerts and in phishing attempts.",
            })

        return analysis

    def generate_explanation(self, hard_indicators, vt_analysis, model_analysis):
        reasons = []

        for indicator in hard_indicators:
            reasons.append({
                "type": indicator["risk"],
                "reason": indicator["description"],
                "weight": indicator["risk"].title(),
                "details": ", ".join(str(d) for d in indicator.get("details", [])[:2]),
                "source": "Technical Analysis",
            })

        urls_found = int(vt_analysis.get("urls_found", 0) or 0)
        mal = int(vt_analysis.get("malicious_count", 0) or 0)
        if urls_found > 0:
            if mal > 0:
                reasons.append({
                    "type": "CRITICAL",
                    "reason": f"VirusTotal detected {mal} malicious URL(s)",
                    "weight": "Critical",
                    "details": f"Checked {urls_found} URL(s)",
                    "source": "VirusTotal API",
                })
            else:
                reasons.append({
                    "type": "MODEL",
                    "reason": f"VirusTotal checked {urls_found} URL(s) and found no malicious results",
                    "weight": "Medium",
                    "details": "Some URLs may still show errors if rate-limited or not completed.",
                    "source": "VirusTotal API",
                })

        for item in model_analysis:
            reasons.append({
                "type": "MODEL",
                "reason": item["finding"],
                "weight": "Medium",
                "details": item["interpretation"],
                "source": "Hybrid LSTM Model",
            })

        if not reasons:
            reasons.append({
                "type": "SAFE",
                "reason": "No suspicious indicators detected",
                "weight": "N/A",
                "details": "Email appears safe based on current checks.",
                "source": "System Decision",
            })

        return reasons

    def generate_simple_reason(self, recommendation, hard_indicators, vt_analysis, trusted_sender, trusted_links, auth_ok, typos):
        if recommendation == "BLOCK":
            if int(vt_analysis.get("malicious_count", 0) or 0) > 0:
                return "This email was blocked because a link was reported as malicious."
            if any(i.get("risk") == "CRITICAL" for i in hard_indicators):
                return "This email was blocked because it contains high-risk technical content."
            if typos:
                return "This email was blocked because the sender/link looks like a typosquatted domain."
            return "This email was blocked because it strongly matches phishing patterns."

        if recommendation == "REVIEW":
            if typos:
                return "This email was marked for review because the sender/link looks like a typosquatted domain."
            if trusted_sender or trusted_links:
                return "This email looks like it came from a known vendor, but it still has some suspicious patterns."
            if not auth_ok:
                return "This email was marked for review because sender authentication did not pass."
            return "This email was marked for review because it may be suspicious."

        return "This email appears safe based on the current checks."

    def save_to_database(self, email_id, subject="", from_addr="", body="", result=None):
        if result is None or email_id is None or self.db_handler is None:
            return False
        try:
            db_result = {
                "decision": "PHISHING" if result["recommendation"] == "BLOCK" else (
                    "SUSPICIOUS" if result["recommendation"] == "REVIEW" else "LEGITIMATE"
                ),
                "model_score": result["probability"] * 100,
                "confidence": result["confidence"] * 100,
                "risk_level": "HIGH" if result["recommendation"] == "BLOCK" else (
                    "MEDIUM" if result["recommendation"] == "REVIEW" else "LOW"
                ),
                "indicators": result.get("hard_indicators", []),
                "explanation": result.get("simple_reason", ""),
                "virustotal_verdict": f"Malicious: {result['virustotal_analysis'].get('malicious_count', 0)}",
            }
            self.db_handler.save_analysis_result(email_id, db_result)
            return True
        except Exception as e:
            print(f"Error saving to database: {e}")
            return False

    def predict(
        self,
        subject="",
        from_addr="",
        to_addr="",
        reply_to="",
        body="",
        date="",
        email_id=None,
        save_to_db=True,
        fast_mode=False,
        auth_results_header=""
    ):
        raw_body = "" if pd.isna(body) else str(body)

        # default result with full schema
        default_result = {
            "is_phishing": False,
            "probability": 0.20,
            "model_probability": 0.20,
            "confidence": 0.42,
            "recommendation": "ALLOW",
            "decision_reason": "Looks safe",
            "simple_reason": "This email appears safe based on the current checks.",
            "risk_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 1},
            "stats": self.get_email_stats(raw_body),
            "model_analysis": [],
            "virustotal_analysis": {
                "urls_found": 0,
                "urls_scanned": 0,
                "malicious_count": 0,
                "suspicious_count": 0,
                "results": [],
                "has_malicious": False,
            },
            "hard_indicators": [],
            "explanation": [],
            "trust": {
                "trusted_sender": False,
                "trusted_links": False,
                "looks_like_confirmation": False,
                "auth_results": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"},
                "typosquatting": [],
            },
        }

        if not raw_body.strip() and not str(subject).strip():
            if save_to_db and email_id:
                self.save_to_database(email_id, subject, from_addr, body, default_result)
            return default_result

        subject_clean = self.clean_text(subject)
        from_clean = self.clean_text(from_addr)
        to_clean = self.clean_text(to_addr)
        reply_clean = self.clean_text(reply_to)
        body_clean = self.clean_text(body)
        date_clean = self.clean_text(date)

        comprehensive_text = (
            f"SUBJECT: {subject_clean} "
            f"FROM: {from_clean} "
            f"TO: {to_clean} "
            f"REPLYTO: {reply_clean} "
            f"BODY: {body_clean} "
            f"DATE: {date_clean}"
        )

        comp_seq = self.tokenizer_comprehensive.texts_to_sequences([comprehensive_text])
        body_seq = self.tokenizer_body.texts_to_sequences([body_clean])
        char_subject_seq = self.tokenizer_char_subject.texts_to_sequences([subject_clean])
        char_body_seq = self.tokenizer_char_body.texts_to_sequences([body_clean])

        comp_pad = pad_sequences(comp_seq, maxlen=self.maxlen_comp, padding="post", truncating="post")
        body_pad = pad_sequences(body_seq, maxlen=self.maxlen_body, padding="post", truncating="post")
        char_subject_pad = pad_sequences(char_subject_seq, maxlen=self.maxlen_char_subject, padding="post", truncating="post")
        char_body_pad = pad_sequences(char_body_seq, maxlen=self.maxlen_char_body, padding="post", truncating="post")

        model_probability = float(
            self.model.predict([comp_pad, body_pad, char_subject_pad, char_body_pad], verbose=0)[0][0]
        )

        hard_indicators = self.extract_hard_indicators(body_clean)

        vt_analysis = self.scan_urls_virustotal(body_clean) if not fast_mode else {
            "urls_found": 0,
            "urls_scanned": 0,
            "malicious_count": 0,
            "suspicious_count": 0,
            "results": [],
            "has_malicious": False,
        }

        model_analysis = self.analyze_model_prediction(
            model_probability,
            subject_clean,
            body_clean,
            from_clean,
            to_clean,
            reply_clean,
        )

        critical_count = len([h for h in hard_indicators if h.get("risk") == "CRITICAL"])
        high_count = len([h for h in hard_indicators if h.get("risk") == "HIGH"])
        medium_count = len([h for h in hard_indicators if h.get("risk") == "MEDIUM"])
        malicious_urls = int(vt_analysis.get("malicious_count", 0) or 0)

        adjusted_probability = model_probability
        soft_signal_score = self.get_soft_signal_score(subject_clean, body_clean, from_clean, reply_clean)

        # Evaluate trust BEFORE making any decisions
        trusted_sender = self._is_trusted_sender(from_clean)
        trusted_links = self._has_trusted_link_domain(body_clean)

        # Only boost with soft signals if NOT trusted
        if not (trusted_sender or trusted_links):
            adjusted_probability = min(adjusted_probability + soft_signal_score, 0.99)

        looks_like_confirmation = any(p in subject_clean or p in body_clean for p in self.confirmation_patterns)

        auth_results = self._parse_auth_results(auth_results_header)
        auth_ok = self._auth_is_strong(auth_results)

        typos = self.detect_typosquatting(from_clean, body_clean)
        typos_count = len(typos)

        recommendation = None
        decision_reason = None
        is_phishing = None

        # --- VirusTotal malicious URL handling ---
        # Trusted URLs are already stripped before VT scanning, so if malicious_urls > 0
        # here it means a genuinely untrusted URL was flagged.
        # Extra safety: if sender is trusted + model score is low + no typos, downgrade to ALLOW.
        if malicious_urls > 0:
            if trusted_sender and model_probability < 0.5 and typos_count == 0:
                # Trusted sender, model says safe — likely a tracking/redirect URL false positive
                adjusted_probability = min(adjusted_probability, 0.50)
                recommendation = "ALLOW"
                decision_reason = "Trusted sender — VT flag likely a tracking URL false positive"
                is_phishing = False
            elif trusted_sender and typos_count == 0:
                # Trusted sender but model score elevated — flag for review, not block
                adjusted_probability = max(adjusted_probability, 0.72)
                recommendation = "REVIEW"
                decision_reason = "Link flagged by VirusTotal but sender appears trusted — review recommended"
                is_phishing = False
            else:
                adjusted_probability = max(adjusted_probability, 0.95)
                recommendation = "BLOCK"
                decision_reason = "Unsafe link detected"
                is_phishing = True

        elif critical_count > 0:
            if trusted_sender and auth_ok and typos_count == 0:
                adjusted_probability = max(adjusted_probability, 0.78)
                recommendation = "REVIEW"
                decision_reason = "Potentially unsafe content detected in otherwise trusted authenticated email"
                is_phishing = False
            elif adjusted_probability >= self.review_threshold:
                adjusted_probability = max(adjusted_probability, 0.92)
                recommendation = "BLOCK"
                decision_reason = "Critical dangerous content detected with elevated phishing score"
                is_phishing = True
            else:
                adjusted_probability = max(adjusted_probability, 0.78)
                recommendation = "REVIEW"
                decision_reason = "Potentially unsafe content detected"
                is_phishing = False

        else:
            # only flag typos if model already suspicious
            if typos_count > 0 and not (trusted_sender and auth_ok) and adjusted_probability >= self.review_threshold:
                adjusted_probability = max(adjusted_probability, 0.80)
                recommendation = "REVIEW"
                decision_reason = "Possible typosquatting domain detected"
                is_phishing = False

            elif (trusted_sender or trusted_links or looks_like_confirmation) and (auth_ok or trusted_sender):
                if trusted_sender and typos_count == 0:
                    # Confirmed trusted sender always gets ALLOW — model score is overridden
                    # because the LSTM may have false positives on legit vendor email patterns
                    recommendation = "ALLOW"
                    decision_reason = "Trusted sender — email classified as safe"
                    is_phishing = False
                    adjusted_probability = min(adjusted_probability, 0.45)
                elif adjusted_probability >= 0.90:
                    # Trusted-style signals but sender not directly confirmed — flag for review
                    recommendation = "REVIEW"
                    decision_reason = "Trusted-style email but model score is very high — review recommended"
                    is_phishing = False
                    adjusted_probability = min(adjusted_probability, 0.88)
                else:
                    recommendation = "ALLOW"
                    decision_reason = "Trusted or confirmation-style email with no strong phishing evidence"
                    is_phishing = False
                    adjusted_probability = min(adjusted_probability, 0.55)

            else:
                if high_count > 0:
                    adjusted_probability = max(adjusted_probability, 0.76)
                if medium_count > 0:
                    adjusted_probability = max(adjusted_probability, 0.66)

                if adjusted_probability >= self.block_threshold:
                    recommendation = "BLOCK"
                    decision_reason = "Strong phishing signals detected"
                    is_phishing = True
                elif adjusted_probability >= self.review_threshold:
                    recommendation = "REVIEW"
                    decision_reason = "Suspicious patterns detected"
                    is_phishing = False
                else:
                    recommendation = "ALLOW"
                    decision_reason = "Looks safe"
                    is_phishing = False

        risk_counts = {
            "CRITICAL": critical_count + (1 if malicious_urls > 0 else 0),
            "HIGH": high_count + (1 if typos_count > 0 else 0),
            "MEDIUM": medium_count,
            "LOW": 1 if recommendation == "ALLOW" else 0,
        }

        explanation = self.generate_explanation(hard_indicators, vt_analysis, model_analysis)

        simple_reason = self.generate_simple_reason(
            recommendation,
            hard_indicators,
            vt_analysis,
            trusted_sender,
            trusted_links,
            auth_ok,
            typos
        )

        # confidence
        confidence = model_probability if adjusted_probability >= 0.5 else (1 - model_probability)
        confidence = min(confidence, 0.98)

        result = {
            "is_phishing": bool(is_phishing),
            "probability": float(adjusted_probability),
            "model_probability": float(model_probability),
            "confidence": float(confidence),
            "recommendation": recommendation,
            "decision_reason": decision_reason,
            "simple_reason": simple_reason,
            "risk_counts": risk_counts,
            "stats": self.get_email_stats(body_clean),
            "model_analysis": model_analysis,
            "virustotal_analysis": vt_analysis,
            "hard_indicators": hard_indicators,
            "explanation": explanation,
            "trust": {
                "trusted_sender": bool(trusted_sender),
                "trusted_links": bool(trusted_links),
                "looks_like_confirmation": bool(looks_like_confirmation),
                "auth_results": auth_results,
                "typosquatting": typos,
            },
        }

        if save_to_db and email_id:
            self.save_to_database(email_id, subject_clean, from_clean, body_clean, result)

        return result

    def close(self):
        if hasattr(self, "db_handler") and self.db_handler:
            self.db_handler.close()


if __name__ == "__main__":
    api_key = env_vars.get("VIRUSTOTAL_API_KEY")
    print("Loaded API KEY:", api_key)

    detector = PhishingDetector(virustotal_api_key=api_key)

    result = detector.predict(
        subject="Security alert",
        from_addr="no-reply@accounts.google.com",
        to_addr="user@example.com",
        reply_to="",
        body="New sign-in to your account. Check activity: https://accounts.google.com/accountchooser?continue=https://myaccount.google.com",
        date="2026-05-15",
        fast_mode=True,
        auth_results_header="spf=pass dkim=pass dmarc=pass"
    )

    print("\nPrediction result")
    print("Recommendation:", result["recommendation"])
    print("Reason:", result["simple_reason"])
    print("Model probability:", result["model_probability"])
    print("Adjusted probability:", result["probability"])
    print("Trust:", result["trust"])

    detector.close()
    