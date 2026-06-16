import time
import re
import requests
from urllib.parse import urlparse


# Known trusted domains — never scan these with VirusTotal
# They are legitimate, commonly flagged due to redirects, and waste API quota
TRUSTED_SCAN_DOMAINS = {
    # Google
    "google.com",
    "accounts.google.com",
    "myaccount.google.com",
    "mail.google.com",
    "drive.google.com",
    "docs.google.com",
    "c.gle",
    "goo.gl",
    # Microsoft
    "microsoft.com",
    "account.microsoft.com",
    "login.microsoftonline.com",
    "office.com",
    "outlook.com",
    "live.com",
    # Apple
    "apple.com",
    "appleid.apple.com",
    # Others
    "paypal.com",
    "github.com",
    "linkedin.com",
}


def _normalize_host(host):
    h = (host or "").lower().strip()
    if ":" in h:
        h = h.split(":", 1)[0]
    if h.startswith("www."):
        h = h[4:]
    return h


def _is_trusted_host(host):
    h = _normalize_host(host)
    return any(h == t or h.endswith("." + t) for t in TRUSTED_SCAN_DOMAINS)


class VirusTotalScanner:
    # initialize virustotal scanner client
    def __init__(self, api_key):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3"
        self.headers = {"x-apikey": api_key} if api_key else None

        # keep polling small to avoid rate limiting
        self.poll_attempts = 4
        self.poll_sleep_seconds = 1.2

    # check whether key is usable
    def is_api_key_configured(self):
        return bool(self.api_key and self.api_key.strip())

    # helper to render short error strings
    def _http_error(self, response):
        body = ""
        try:
            body = (response.text or "")[:200]
        except Exception:
            body = ""
        return f"API error {response.status_code} {body}".strip()

    # submit url to vt and return analysis id
    def _submit_url(self, url):
        submit_url = f"{self.base_url}/urls"
        data = {"url": url}

        response = requests.post(submit_url, headers=self.headers, data=data, timeout=15)

        # accept 200 and 202 as success
        if response.status_code not in (200, 202):
            return None, self._http_error(response)

        result = response.json()
        analysis_id = result.get("data", {}).get("id")
        if not analysis_id:
            return None, "Missing analysis id in VirusTotal response"
        return analysis_id, None

    # poll analysis endpoint until completed
    def _poll_analysis(self, analysis_id):
        analysis_url = f"{self.base_url}/analyses/{analysis_id}"

        last_error = None
        for _ in range(self.poll_attempts):
            response = requests.get(analysis_url, headers=self.headers, timeout=15)
            if response.status_code != 200:
                last_error = self._http_error(response)
                time.sleep(self.poll_sleep_seconds)
                continue

            data = response.json()
            attrs = data.get("data", {}).get("attributes", {}) or {}
            status = attrs.get("status")

            # completed analysis returns aggregated stats
            if status == "completed":
                stats = attrs.get("stats") or {}
                return stats, None

            # queued or in progress
            time.sleep(self.poll_sleep_seconds)

        return None, last_error or "VirusTotal analysis not completed in time"

    # check one url and return normalized stats
    def check_url(self, url):
        # skip when no key
        if not self.is_api_key_configured():
            return {
                "status": "unavailable",
                "message": "VirusTotal API key not configured",
                "url": url,
            }

        # skip trusted domains — no need to scan, avoids false positives and API waste
        try:
            host = urlparse(url).netloc
            if _is_trusted_host(host):
                return {
                    "status": "skipped",
                    "message": "Trusted domain — skipped VT scan",
                    "url": url,
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 0,
                    "is_malicious": False,
                    "threat_level": "LOW",
                }
        except Exception:
            pass

        try:
            analysis_id, submit_error = self._submit_url(url)
            if submit_error:
                return {
                    "status": "error",
                    "message": submit_error,
                    "url": url,
                }

            stats, poll_error = self._poll_analysis(analysis_id)
            if poll_error or not stats:
                return {
                    "status": "error",
                    "message": poll_error or "No stats returned",
                    "url": url,
                }

            malicious_count = int(stats.get("malicious", 0) or 0)
            suspicious_count = int(stats.get("suspicious", 0) or 0)
            undetected_count = int(stats.get("undetected", 0) or 0)

            return {
                "status": "success",
                "url": url,
                "malicious": malicious_count,
                "suspicious": suspicious_count,
                "undetected": undetected_count,
                "is_malicious": malicious_count > 0,
                "threat_level": "CRITICAL" if malicious_count > 0 else "MEDIUM" if suspicious_count > 0 else "LOW",
            }

        except requests.exceptions.Timeout:
            return {
                "status": "timeout",
                "message": "VirusTotal request timeout",
                "url": url,
            }
        except Exception as e:
            return {
                "status": "error",
                "message": str(e),
                "url": url,
            }

    # scan urls inside a text payload and aggregate results
    def scan_urls(self, text):
        # include full path and query to avoid missing shortened and app urls
        url_pattern = r"http[s]?://[^\s<>\"']+"
        all_urls = list(set(re.findall(url_pattern, text or "")))

        # filter out trusted domains before scanning — double safety net
        urls_to_scan = []
        skipped_results = []
        for url in all_urls:
            try:
                host = urlparse(url).netloc
                if _is_trusted_host(host):
                    skipped_results.append({
                        "status": "skipped",
                        "message": "Trusted domain — skipped VT scan",
                        "url": url,
                        "malicious": 0,
                        "suspicious": 0,
                        "is_malicious": False,
                        "threat_level": "LOW",
                    })
                else:
                    urls_to_scan.append(url)
            except Exception:
                urls_to_scan.append(url)

        vt_results = list(skipped_results)
        malicious_count = 0
        suspicious_count = 0
        urls_scanned_success = 0

        for url in urls_to_scan[:5]:
            vt_result = self.check_url(url)
            vt_results.append(vt_result)

            # only count as scanned if actually succeeded
            if vt_result.get("status") == "success":
                urls_scanned_success += 1

            # only count as malicious on confirmed success — ignore errors/timeouts
            if vt_result.get("status") == "success" and vt_result.get("is_malicious"):
                malicious_count += 1

            if vt_result.get("status") == "success" and int(vt_result.get("suspicious", 0) or 0) > 0:
                suspicious_count += 1

        return {
            "urls_found": len(all_urls),
            "urls_scanned": urls_scanned_success,
            "malicious_count": malicious_count,
            "suspicious_count": suspicious_count,
            "results": vt_results,
            "has_malicious": malicious_count > 0,
        }
    