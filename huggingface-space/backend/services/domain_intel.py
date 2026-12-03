"""
domain_intel.py
---------------
Real-time Zero-Day Domain Intelligence:
  1. SSL/TLS Certificate Inspection (validity, issuer, expiry days)
  2. RDAP / WHOIS Domain Age Lookup (creation date, age in days, registrar)

Designed with strict bounded timeouts (1.5s) and in-memory caching so
offline/sandboxed environments or unreachable hosts never block API responses.
"""

from datetime import datetime, timezone
from functools import lru_cache
import ipaddress
import socket
import ssl
from typing import Any, Dict, Optional

import requests


def _is_ip_or_local(host: str) -> bool:
    if not host or host in ("localhost", "127.0.0.1", "::1") or "." not in host:
        return True
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _registrable_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return host.lower().strip(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _inspect_ssl(host: str, timeout: float = 1.5) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ssl_valid": None,
        "ssl_issuer": None,
        "ssl_days_remaining": None,
        "ssl_error": None,
    }
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return result
                result["ssl_valid"] = True
                issuer_tuples = cert.get("issuer", ())
                issuer_map = {k: v for part in issuer_tuples for k, v in part}
                result["ssl_issuer"] = issuer_map.get("organizationName") or issuer_map.get("commonName")
                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    result["ssl_days_remaining"] = (exp_dt - datetime.now(timezone.utc)).days
    except ssl.SSLCertVerificationError as exc:
        result["ssl_valid"] = False
        result["ssl_error"] = f"SSL certificate verification failed: {exc.verify_message}"
    except ssl.SSLError as exc:
        result["ssl_valid"] = False
        result["ssl_error"] = f"SSL error: {exc.reason or str(exc)}"
    except (socket.timeout, OSError):
        # Host unreachable / no HTTPS port 443 / offline
        pass
    return result


def _inspect_rdap(domain: str, timeout: float = 1.8) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "domain_age_days": None,
        "created_date": None,
        "registrar": None,
    }
    try:
        resp = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=timeout,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "PhishGuard-AI/2.4"},
        )
        if resp.status_code != 200:
            return result
        data = resp.json()
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                raw_date = ev["eventDate"].replace("Z", "+00:00")
                try:
                    dt = datetime.fromisoformat(raw_date)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    result["created_date"] = dt.strftime("%Y-%m-%d")
                    result["domain_age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
                except ValueError:
                    pass
                break
        for ent in data.get("entities", []):
            if "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1:
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            result["registrar"] = str(item[3])
                            break
                if result["registrar"]:
                    break
    except Exception:
        pass
    return result


@lru_cache(maxsize=512)
def inspect_domain(hostname: Optional[str]) -> Dict[str, Any]:
    """
    Performs cached SSL + RDAP/WHOIS intelligence on a hostname.
    Returns risk delta, reasons, positive signals, and telemetry fields.
    """
    host = (hostname or "").strip().lower()
    if _is_ip_or_local(host):
        return {
            "status": "skipped",
            "domain": host,
            "ssl_valid": None,
            "ssl_issuer": None,
            "ssl_days_remaining": None,
            "ssl_error": None,
            "domain_age_days": None,
            "created_date": None,
            "registrar": None,
            "score_delta": 0,
            "reasons": [],
            "positive_signals": [],
        }

    reg_domain = _registrable_domain(host)
    ssl_info = _inspect_ssl(host)
    rdap_info = _inspect_rdap(reg_domain)

    score_delta = 0
    reasons = []
    positive_signals = []

    age = rdap_info.get("domain_age_days")
    if age is not None:
        if age < 30:
            score_delta += 20
            reasons.append(f"Newly registered domain ({age} days old) — elevated zero-day phishing risk")
        elif age < 90:
            score_delta += 8
            reasons.append(f"Recently registered domain ({age} days old)")
        elif age >= 365:
            score_delta -= 5
            positive_signals.append(f"Established domain age ({age // 365}+ years, created {rdap_info.get('created_date')})")

    if ssl_info.get("ssl_valid") is False:
        score_delta += 15
        reasons.append(ssl_info.get("ssl_error") or "Invalid or untrusted SSL/TLS certificate")
    elif ssl_info.get("ssl_valid") is True:
        issuer = ssl_info.get("ssl_issuer") or "Trusted CA"
        days_rem = ssl_info.get("ssl_days_remaining")
        if days_rem is not None and days_rem >= 0:
            positive_signals.append(f"Valid SSL/TLS certificate ({issuer}, {days_rem} days left)")

    return {
        "status": "completed",
        "domain": reg_domain,
        **ssl_info,
        **rdap_info,
        "score_delta": score_delta,
        "reasons": reasons,
        "positive_signals": positive_signals,
    }
