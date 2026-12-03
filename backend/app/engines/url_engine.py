import re
import math
import asyncio
import unicodedata
import httpx
import asyncwhois
import tldextract
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qsl, unquote
from app.config.config import settings
from app.engines.base_engine import BaseEngine
from app.engines.registry import engine_registry
from app.models.engine_result import EngineResult, EngineStatus, EvidenceItem
from app.models.scan_input import ScanInput

AUTHENTIC_BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.in", "google.co.uk", "youtube.com", "gmail.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
}

TARGET_BRANDS = list(AUTHENTIC_BRAND_DOMAINS.keys())

CONFUSABLE_CHAR_MAP = {
    # Cyrillic confusables
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u0432": "b", "\u043d": "h", "\u043a": "k",
    "\u043c": "m", "\u0442": "t",
    # Greek confusables
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    # Latin/extended confusables
    "\u0131": "i", "\u0261": "g", "\u00e5": "a", "\u00e0": "a", "\u00e1": "a",
    "\u00e2": "a", "\u00e4": "a", "\u00e9": "e", "\u00e8": "e", "\u00ea": "e",
    "\u00eb": "e", "\u00ed": "i", "\u00ec": "i", "\u00ee": "i", "\u00ef": "i",
    "\u00f3": "o", "\u00f2": "o", "\u00f4": "o", "\u00f6": "o", "\u00f8": "o",
    "\u00fa": "u", "\u00f9": "u", "\u00fb": "u", "\u00fc": "u", "\u0142": "l",
}

REDIRECT_QUERY_KEYS = frozenset({
    "url", "redirect", "redirect_url", "redirect_uri", "next", "dest",
    "destination", "target", "continue", "return", "return_to", "q", "u", "link",
})

DANGEROUS_DOWNLOAD_EXTENSIONS = (".exe", ".apk", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".jar")


def _normalize_idn_hostname(hostname: str) -> str:
    """Normalizes Punycode/IDN hostnames to NFKC lowercase Unicode."""
    clean = (hostname or "").strip().lower().rstrip(".")
    if not clean:
        return ""
    try:
        if "xn--" in clean:
            clean = clean.encode("ascii").decode("idna")
    except Exception:
        pass
    return unicodedata.normalize("NFKC", clean).lower()


def _to_confusable_skeleton(text: str) -> str:
    return "".join(CONFUSABLE_CHAR_MAP.get(ch, ch) for ch in text.lower())


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    if ord(ch) < 128:
        return "LATIN"
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "HAN", "HIRAGANA", "KATAKANA", "HANGUL", "ARABIC", "HEBREW"):
        if script in name:
            return script
    return "OTHER"


def _edit_distance_le_2(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        new_dp = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            new_dp.append(min(new_dp[-1] + 1, dp[j] + 1, dp[j - 1] + cost))
        dp = new_dp
    return dp[-1]


def _analyze_idn_homograph(hostname: str, root_domain: str) -> tuple[bool, str | None, str]:
    """
    Distinguishes legitimate internationalized domains from homograph/confusable attacks.
    Returns: (is_homograph_attack, impersonated_brand, reason_detail)
    """
    raw_host = (hostname or "").strip().lower().rstrip(".")
    has_punycode_or_non_ascii = raw_host.startswith("xn--") or ".xn--" in raw_host or any(ord(c) > 127 for c in raw_host)
    if not has_punycode_or_non_ascii:
        return False, None, ""

    normalized_host = _normalize_idn_hostname(raw_host)
    labels = [lbl for lbl in normalized_host.split(".") if lbl]

    # 1. Mixed-script label detection (e.g. Latin + Cyrillic in the same label)
    for label in labels:
        scripts = {s for s in (_char_script(c) for c in label) if s is not None}
        if len(scripts) > 1:
            skeleton = _to_confusable_skeleton(normalized_host)
            return True, None, f"Mixed-script Unicode label detected in '{normalized_host}' (skeleton: '{skeleton}')."

    # 2. Confusable character / brand skeleton comparison
    has_confusable_char = any(ch in CONFUSABLE_CHAR_MAP for ch in normalized_host)
    skeleton_host = _to_confusable_skeleton(normalized_host)
    skeleton_root = _to_confusable_skeleton(_normalize_idn_hostname(root_domain) if root_domain else normalized_host)

    for brand, authentic_domains in AUTHENTIC_BRAND_DOMAINS.items():
        if root_domain.lower() in authentic_domains:
            continue
        for auth_dom in authentic_domains:
            auth_label = auth_dom.split(".")[0]
            skel_label = skeleton_root.split(".")[0] if skeleton_root else skeleton_host.split(".")[0]
            if skeleton_root == auth_dom or brand in skeleton_host:
                return True, brand, f"IDN/confusable domain '{normalized_host}' visually impersonates '{brand}'."
            max_dist = 2 if (len(auth_label) >= 6 and len(skel_label) >= 6) else 1
            if has_confusable_char and len(auth_label) >= 5 and _edit_distance_le_2(skel_label, auth_label) <= max_dist:
                return True, brand, f"Confusable IDN domain '{normalized_host}' closely resembles '{auth_dom}'."

    # 3. Non-Latin script (e.g. pure Cyrillic/Greek) with confusable characters mapped to a brand
    if has_confusable_char:
        non_latin_confusables = any(ord(c) > 0x024F and c in CONFUSABLE_CHAR_MAP for c in normalized_host)
        if non_latin_confusables:
            return True, None, f"Domain '{normalized_host}' contains Cyrillic/Greek homoglyph characters."

    # Otherwise: legitimate single-script IDN (e.g. münchen.de, café.fr, 日本.jp)
    return False, None, ""


OAUTH_METADATA_QUERY_KEYS = frozenset({"iss", "issuer", "origin", "aud", "client_id", "scope", "state"})


def _detect_suspicious_redirect_param(url: str, root_domain: str) -> str | None:
    """Detects external redirect URLs embedded in query parameters."""
    parsed = urlparse(url)
    if not parsed.query:
        return None
    for key, val in parse_qsl(parsed.query, keep_blank_values=False):
        if key.lower() in OAUTH_METADATA_QUERY_KEYS:
            continue
        if key.lower() in REDIRECT_QUERY_KEYS or "http://" in val.lower() or "https://" in val.lower():
            decoded = unquote(val).strip()
            if decoded.startswith(("http://", "https://", "//")):
                target_host = (urlparse(decoded if not decoded.startswith("//") else f"https:{decoded}").hostname or "").lower()
                if (
                    target_host
                    and target_host != root_domain.lower()
                    and not target_host.endswith(f".{root_domain.lower()}")
                    and not threat_store.is_whitelisted_domain(decoded)
                ):
                    return decoded
    return None


def lexical_heuristics(url: str, is_whitelisted: bool = False, root_domain: str = "") -> dict:
    """Analyze URL string for suspicious patterns."""
    score = 0.0
    flags = []
    evidence = []
    
    # Pre-parse URL
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    normalized_host = _normalize_idn_hostname(hostname)
    path = parsed.path or ""
    
    # 1. IP-based host
    if re.search(r'://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
        score += 0.3
        flags.append("ip_based_host")
        
    # 2. @ symbol check (credential injection)
    if "@" in url:
        score += 0.2
        flags.append("at_symbol_present")
        
    # 3. Hyphen count
    hostname_clean = url.split("://")[-1].split("/")[0]
    hyphen_count = hostname_clean.count("-")
    if hyphen_count >= 3 and not is_whitelisted:
        score += 0.2
        flags.append(f"high_hyphen_count({hyphen_count})")
        
    # 4. Suspicious TLDs
    suspicious_tlds = [".xyz", ".top", ".cc", ".tk", ".ml", ".ga", ".cf", ".gq"]
    has_suspicious_tld = any(hostname.endswith(t) for t in suspicious_tlds)
    if has_suspicious_tld and not is_whitelisted:
        score += 0.4
        flags.append("suspicious_tld")
        
    # 5. URL Shorteners
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cli.gs"]
    if any(hostname == s or hostname.endswith(f".{s}") for s in shorteners):
        flags.append("url_shortener")

    # Homograph / IDN / Punycode Attacks (distinguishing legitimate IDNs from homograph spoofing)
    is_homograph, homograph_brand, homograph_reason = _analyze_idn_homograph(hostname, root_domain)
    if is_homograph and not is_whitelisted:
        score += 0.70
        flags.append("homograph_punycode_attack")
        evidence.append(EvidenceItem(
            key="HOMOGRAPH_ATTACK",
            value=normalized_host or hostname,
            description=homograph_reason or "Domain uses confusable Unicode/Punycode characters to deceive visual inspection."
        ))
        if homograph_brand:
            flags.append("brand_impersonation_spoofing")
            evidence.append(EvidenceItem(
                key="BRAND_SPOOFING",
                value=homograph_brand,
                description=f"IDN homograph impersonation of brand '{homograph_brand}'."
            ))

    # Brand Impersonation / Subdomain Nesting Spoofing (normalized hostname only, never URL path)
    if not is_whitelisted and root_domain:
        lower_host = normalized_host or hostname.lower()
        host_tokens = set(re.split(r"[.-]+", lower_host))
        matched_brand = None
        for brand, authentic_domains in AUTHENTIC_BRAND_DOMAINS.items():
            if root_domain.lower() in authentic_domains:
                continue
            if brand in host_tokens or any(
                (brand in label and len(brand) >= 5) for label in lower_host.split(".")[:-1]
            ) or brand in _to_confusable_skeleton(lower_host.split(".")[0]):
                matched_brand = brand
                break
        if matched_brand:
            score += 0.60
            flags.append("brand_impersonation_spoofing")
            evidence.append(EvidenceItem(
                key="BRAND_SPOOFING",
                value=matched_brand,
                description=f"Deceptive impersonation of brand '{matched_brand}' detected in hostname '{lower_host}'."
            ))

    # Suspicious external redirect query parameters (applies even on whitelisted domains)
    redirect_target = _detect_suspicious_redirect_param(url, root_domain or hostname)
    if redirect_target:
        score += 0.45
        flags.append("suspicious_external_redirect")
        evidence.append(EvidenceItem(
            key="EXTERNAL_REDIRECT",
            value=redirect_target,
            description=f"URL contains an external redirect parameter pointing to '{redirect_target}'."
        ))

    # Dangerous executable download path (applies even on whitelisted domains)
    lower_path = path.lower()
    if any(lower_path.endswith(ext) for ext in DANGEROUS_DOWNLOAD_EXTENSIONS):
        score += 0.35
        flags.append("dangerous_download_extension")
        evidence.append(EvidenceItem(
            key="DANGEROUS_DOWNLOAD",
            value=path,
            description="URL path points directly to an executable or script payload."
        ))

    # Open Redirect Signature (Double Slash in path)
    idx = url.find("//", url.find("://") + 3) if "://" in url else url.find("//")
    if idx != -1:
        score += 0.25 if is_whitelisted else 0.0
        flags.append("double_slash_redirect")
        evidence.append(EvidenceItem(
            key="DOUBLE_SLASH_REDIRECT",
            value=idx,
            description=f"Double-slash redirect artifact detected at index {idx}."
        ))

    # If domain is verified on whitelist AND has no suspicious evasion/redirect/payload indicators
    has_whitelisted_evasion = any(
        f in flags for f in (
            "ip_based_host",
            "at_symbol_present",
            "suspicious_external_redirect",
            "dangerous_download_extension",
            "double_slash_redirect",
        )
    )
    if is_whitelisted and not has_whitelisted_evasion:
        return {"lexical_score": 0.0, "lexical_flags": flags, "evidence": evidence}
    if is_whitelisted and has_whitelisted_evasion:
        return {"lexical_score": min(score, 1.0), "lexical_flags": flags, "evidence": evidence}

    # --- Core Lexical & Host Features for Untrusted Domains ---

    # 6. URL Length Deviation
    url_length = len(url)
    if url_length >= 75:
        flags.append("url_length_anomaly")
        evidence.append(EvidenceItem(
            key="URL_LENGTH", 
            value=url_length, 
            description=f"Total URL length is {url_length} characters, exceeding normal limits."
        ))

    # 7. Path Length Deviation
    path_length = len(path)
    if path_length >= 20:
        flags.append("path_length_anomaly")
        evidence.append(EvidenceItem(
            key="PATH_LENGTH",
            value=path_length,
            description=f"URL path depth is {path_length} characters."
        ))

    # 8. Subdomain Depth Count
    parts = hostname.split('.')
    subdomains = max(0, len(parts) - 2)
    if len(parts) > 0 and parts[0] == "www":
        subdomains = max(0, subdomains - 1)
        
    if subdomains >= 2:
        flags.append("subdomain_depth_anomaly")
        evidence.append(EvidenceItem(
            key="SUBDOMAIN_DEPTH",
            value=subdomains,
            description=f"Hostname exhibits excessive subdomain nesting: {subdomains} layers."
        ))

    # 9. Suspicious Keyword Matches
    target_text = (hostname + path).lower()
    keywords = ["login", "verify", "secure", "account", "banking", "update"]
    matched = [k for k in keywords if k in target_text]
    if matched:
        flags.append("suspicious_keywords")
        evidence.append(EvidenceItem(
            key="SUSPICIOUS_KEYWORDS",
            value=matched,
            description=f"Security-critical keywords detected in URL path/subdomain: {', '.join(matched)}."
        ))
        if has_suspicious_tld:
            score += 0.25
            flags.append("suspicious_tld_with_credential_harvesting")

    # 10. Open Redirect Signature (Double Slash)
    # Start looking just after the scheme designation
    idx = url.find("//", url.find("://") + 3) if "://" in url else url.find("//")
    if idx != -1:
        flags.append("double_slash_redirect")
        evidence.append(EvidenceItem(
            key="DOUBLE_SLASH_REDIRECT",
            value=idx,
            description=f"Double-slash redirect artifact detected at index {idx}."
        ))

    # 11. Unencrypted Protocol Check
    if parsed.scheme.lower() == "http":
        flags.append("http_without_https")
        evidence.append(EvidenceItem(
            key="HTTP_WITHOUT_HTTPS",
            value=True,
            description="Protocol defaults to unencrypted HTTP."
        ))

    # 12. Non-Standard Port Mapping
    if parsed.port and parsed.port not in [80, 443]:
        flags.append("non_standard_port")
        evidence.append(EvidenceItem(
            key="NON_STANDARD_PORT",
            value=parsed.port,
            description=f"URL points to non-standard HTTP port: {parsed.port}."
        ))

    # 13. HTTPS Spoofing (Domain Context)
    if "http" in hostname.lower():
        flags.append("https_in_hostname")
        evidence.append(EvidenceItem(
            key="HTTPS_IN_HOSTNAME",
            value=True,
            description="Deceptive 'http/https' string found within the hostname payload."
        ))

    # 14. Shannon Entropy
    def shannon_entropy(data: str) -> float:
        if not data:
            return 0.0
        prob = [float(data.count(c)) / len(data) for c in dict.fromkeys(list(data))]
        return -sum(p * math.log(p, 2) for p in prob)

    entropy = shannon_entropy(hostname)
    if entropy >= 4.0:
        flags.append("high_shannon_entropy")
        evidence.append(EvidenceItem(
            key="SHANNON_ENTROPY",
            value=round(entropy, 2),
            description=f"Hostname strings exhibits high character entropy: {round(entropy, 2)}."
        ))

    # 15. Digit-to-Letter Ratio
    letters = sum(c.isalpha() for c in hostname)
    digits = sum(c.isdigit() for c in hostname)
    digit_ratio = (digits / letters) if letters > 0 else (1.0 if digits > 0 else 0.0)
    if digit_ratio >= 0.2:
        flags.append("high_digit_ratio")
        ratio_pct = round(digit_ratio * 100, 1)
        evidence.append(EvidenceItem(
            key="DIGIT_TO_LETTER_RATIO",
            value=round(digit_ratio, 3),
            description=f"Hostname comprises an unusual high density of numerical digits: {ratio_pct}%."
        ))

    # 16. Special Character Overload
    special_chars = sum(url.count(c) for c in ['?', '=', '&', '%', '_'])
    if special_chars >= 5:
        flags.append("special_char_overload")
        evidence.append(EvidenceItem(
            key="SPECIAL_CHAR_COUNT",
            value=special_chars,
            description=f"Detected a massive load of query-modifier characters: {special_chars} occurrences."
        ))

    # 17. Base64 Obfuscation
    query = parsed.query
    base64_overload = False
    if query:
        params = parse_qsl(query, keep_blank_values=True)
        # B64 payload > 30 chars
        b64_pattern = re.compile(r'^[A-Za-z0-9+/\-_]{30,}={0,2}$')
        for key, val in params:
            if b64_pattern.match(val):
                base64_overload = True
                break
                
    if base64_overload:
        flags.append("base64_obfuscation")
        evidence.append(EvidenceItem(
            key="BASE64_OBFUSCATION",
            value=True,
            description="Detected Base64-encoded execution string inside the URL query payload."
        ))

    return {"lexical_score": min(score, 1.0), "lexical_flags": flags, "evidence": evidence}

from app.intelligence.provider_resilience import (
    ProviderCallResult,
    ResilientProviderClient,
    parse_retry_after,
)

gsb_resilience = ResilientProviderClient(
    "GSB",
    cache_maxsize=1000,
    cache_ttl_seconds=900.0,
    max_concurrency=4,
    max_retries=2,
    base_backoff_seconds=0.5,
    max_backoff_seconds=4.0,
    circuit_failure_threshold=3,
    circuit_cooldown_seconds=30.0,
)


async def check_google_safe_browsing(url: str) -> dict:
    """Call the Google Safe Browsing API with caching, deduplication, backoff, and circuit breaking."""
    api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY
    if not api_key or api_key.strip() in ("", "dummy") or "your_" in api_key.lower():
        return {"gsb_score": 0.0, "error": "GSB_API_KEY_NOT_CONFIGURED"}

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "SecureShieldAI", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    async def _call() -> ProviderCallResult:
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(endpoint, json=payload, timeout=5.0)
                if response.status_code == 200:
                    data = response.json()
                    matches = data.get("matches", [])
                    if matches:
                        threat_types = list(set(m["threatType"] for m in matches))
                        return ProviderCallResult(ok=True, status_code=200, data={"gsb_score": 1.0, "gsb_threats": threat_types})
                    return ProviderCallResult(ok=True, status_code=200, data={"gsb_score": 0.0, "gsb_threats": []})

                retry_after = None
                if response.status_code == 429:
                    retry_after = int(max(1.0, parse_retry_after(response.headers.get("Retry-After"), default=2.0)))
                return ProviderCallResult(
                    ok=False,
                    status_code=response.status_code,
                    error=f"GSB_API_ERROR_{response.status_code}",
                    retry_after_seconds=retry_after,
                )
        except Exception as exc:
            return ProviderCallResult(ok=False, status_code=None, error=str(exc))

    res = await gsb_resilience.execute(url, _call)
    if res.ok:
        return res.data
    out: dict = {"gsb_score": 0.0, "error": res.error or "GSB_UNAVAILABLE"}
    if res.retry_after_seconds:
        out["retry_after_seconds"] = res.retry_after_seconds
    return out

async def _get_domain_age_days(domain: str) -> int | None:
    try:
        # Strictly enforce maximum 2-second timeout
        result = await asyncio.wait_for(asyncwhois.aio_whois(domain), timeout=2.0)
        created = result.parser_dict.get('created')
        
        if not created:
            return None
            
        if isinstance(created, list):
            dates = [d for d in created if isinstance(d, datetime)]
            if not dates:
                return None
            dt = min(dates)
        elif isinstance(created, datetime):
            dt = created
        else:
            return None
            
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        return max(0, (now - dt).days)
    except Exception:
        # WHOIS errors/timeouts must not fail the engine
        return None

class URLEngine(BaseEngine):
    @property
    def name(self) -> str:
        return "url_engine"

    async def analyze(self, input_data: ScanInput) -> EngineResult:
        url = input_data.url
        if not url:
            return EngineResult.skipped(self.name, "No URL provided")
            
        # 1. Primary Check: Verified global threat feeds (URLhaus / OpenPhish)
        from app.intelligence.threat_feeds import threat_store
        threat_match = threat_store.lookup_url(url)

        # Feature 18: DOMAIN_AGE_DAYS & Root Domain Extraction
        domain_age = None
        root_domain = ""
        try:
            # Safely extract root domain avoiding TLD confusion (e.g. co.uk)
            ext = tldextract.extract(url)
            if ext.domain and ext.suffix:
                root_domain = f"{ext.domain}.{ext.suffix}"
                domain_age = await _get_domain_age_days(root_domain)
        except Exception:
            pass

        is_whitelisted = False
        if not threat_match:
            is_whitelisted = threat_store.is_whitelisted_domain(url)
            if not is_whitelisted and root_domain:
                is_whitelisted = threat_store.is_whitelisted_domain(root_domain)

        heuristics = lexical_heuristics(url, is_whitelisted=is_whitelisted, root_domain=root_domain)

        from app.intelligence.external_providers import (
            _normalize_public_ip,
            check_abuseipdb,
            check_alienvault_otx,
        )

        parsed_host = (urlparse(url).hostname or "").strip()
        is_public_ip = _normalize_public_ip(parsed_host) is not None
        otx_indicator = parsed_host if is_public_ip else (root_domain or parsed_host)
        otx_type = "ip" if is_public_ip else "domain"

        gsb_raw, abuse_raw, otx_raw = await asyncio.gather(
            check_google_safe_browsing(url),
            check_abuseipdb(parsed_host),
            check_alienvault_otx(otx_indicator, indicator_type=otx_type),
            return_exceptions=True,
        )

        gsb_result = gsb_raw if isinstance(gsb_raw, dict) else {"gsb_score": 0.0, "error": "GSB_EXCEPTION"}
        abuse_res = abuse_raw if isinstance(abuse_raw, dict) else {"provider": "abuseipdb", "verdict": "unknown", "score": 0.0, "error": "ABUSEIPDB_EXCEPTION"}
        otx_res = otx_raw if isinstance(otx_raw, dict) else {"provider": "alienvault_otx", "verdict": "unknown", "score": 0.0, "error": "OTX_EXCEPTION"}

        lexical = heuristics["lexical_score"]
        gsb = gsb_result["gsb_score"]
        abuse_score = float(abuse_res.get("score", 0.0) or 0.0)
        otx_score = float(otx_res.get("score", 0.0) or 0.0)

        has_whitelisted_evasion = any(
            f in heuristics["lexical_flags"]
            for f in (
                "ip_based_host",
                "at_symbol_present",
                "suspicious_external_redirect",
                "dangerous_download_extension",
                "double_slash_redirect",
            )
        )
        if threat_match:
            # Verified malicious in global threat intelligence database
            combined_score = 1.0
            confidence_level = 0.95
        elif gsb >= 1.0:
            # GSB-confirmed threat produces a risk_score of at least 90,
            # with lexical heuristics scaling the remaining [90, 100] interval.
            combined_score = min(1.0, 0.90 + (lexical * 0.10))
            confidence_level = 0.85
        elif "homograph_punycode_attack" in heuristics["lexical_flags"] or "brand_impersonation_spoofing" in heuristics["lexical_flags"]:
            # High-signal active deception attack
            combined_score = max(0.85, lexical)
            confidence_level = 0.90
        elif gsb > 0:
            combined_score = lexical * 0.4 + gsb * 0.6
            confidence_level = 0.80
        elif is_whitelisted and not has_whitelisted_evasion:
            # Verified top trusted destination without evasion/redirect/payload signs
            combined_score = 0.0
            confidence_level = 0.95
        else:
            max_external = max(gsb, abuse_score, otx_score)
            malicious_providers = sum(
                1 for res in (abuse_res, otx_res) if res.get("verdict") == "malicious"
            )
            if malicious_providers >= 2:
                # Corroborated malicious intelligence across multiple independent providers (no double-counting sum)
                corroborated = min(0.95, max_external + 0.15)
                combined_score = min(1.0, max(lexical * 0.3 + corroborated * 0.7, corroborated))
                confidence_level = 0.90
            elif max_external > 0.0:
                if lexical >= 0.40:
                    # Single secondary provider corroborated by strong independent local evidence
                    combined_score = min(1.0, lexical * 0.55 + max_external * 0.45)
                    confidence_level = 0.82
                else:
                    # Single secondary provider without strong local corroboration cannot
                    # independently escalate an otherwise clean URL to Phishing/Malware
                    combined_score = min(0.44, max_external * 0.50 + lexical * 0.20)
                    confidence_level = 0.70
            else:
                combined_score = lexical * 0.7 + gsb * 0.3
                confidence_level = 0.80

        flags = list(heuristics["lexical_flags"]) + list(gsb_result.get("gsb_threats", []))
        evidence = list(heuristics.get("evidence", []))

        # Append non-duplicated external intelligence flags & evidence
        if not (is_whitelisted and not has_whitelisted_evasion):
            if abuse_res.get("verdict") in ("malicious", "suspicious"):
                flag_name = f"abuseipdb_{abuse_res['verdict']}"
                if flag_name not in flags:
                    flags.append(flag_name)
                evidence.append(EvidenceItem(
                    key="ABUSEIPDB_REPUTATION",
                    value={
                        "abuse_confidence_score": abuse_res.get("abuse_confidence_score"),
                        "total_reports": abuse_res.get("total_reports"),
                        "country_code": abuse_res.get("country_code"),
                    },
                    description=f"AbuseIPDB reported IP reputation as {abuse_res['verdict']} (confidence {abuse_res.get('abuse_confidence_score')}%).",
                ))

            if otx_res.get("verdict") in ("malicious", "suspicious"):
                flag_name = f"otx_{otx_res['verdict']}"
                if flag_name not in flags:
                    flags.append(flag_name)
                evidence.append(EvidenceItem(
                    key="ALIENVAULT_OTX_INTEL",
                    value={
                        "pulse_count": otx_res.get("pulse_count"),
                        "relevant_pulse_count": otx_res.get("relevant_pulse_count"),
                    },
                    description=f"AlienVault OTX matched {otx_res.get('pulse_count')} threat pulse(s) ({otx_res['verdict']}).",
                ))

        if threat_match:
            source = threat_match.get("source", "ThreatFeed")
            threat_type = threat_match.get("threat_type", "malware_download")
            tags = threat_match.get("tags", "")
            flags.extend(["known_malicious_url", f"{source.lower()}_malicious"])
            evidence.append(EvidenceItem(
                key="THREAT_FEED_MATCH",
                value={
                    "threat_type": threat_type,
                    "source": source,
                    "tags": tags,
                },
                description=f"Confirmed active malicious URL in global {source} database ({threat_type})."
            ))

        if is_whitelisted and not threat_match:
            flags.append("whitelisted_trusted_domain")
            evidence.append(EvidenceItem(
                key="WHITELISTED_DOMAIN",
                value=True,
                description="Root domain is verified on global top trusted website whitelist."
            ))
        
        if domain_age is not None:
            if domain_age < 14:
                flags.append("newly_registered_domain")
                evidence.append(EvidenceItem(
                    key="DOMAIN_AGE_DAYS",
                    value=domain_age,
                    description=f"Root domain is exceedingly new. Registered {domain_age} days ago."
                ))
            else:
                evidence.append(EvidenceItem(
                    key="DOMAIN_AGE_DAYS",
                    value=domain_age,
                    description=f"Root domain registered {domain_age} days ago."
                ))
        
        status = EngineStatus.SUCCESS
        error_message = None
        if threat_match:
            status = EngineStatus.SUCCESS
            error_message = None
        elif "error" in gsb_result:
            status = EngineStatus.PARTIAL
            error_message = gsb_result["error"]
            
        # risk_score (0-100), confidence scaled by threat intelligence
        return self._build_result(
            risk_score=combined_score * 100.0,
            confidence=confidence_level,
            flags=flags,
            evidence=evidence,
            status=status,
            error_message=error_message,
            metadata={
                **heuristics,
                **gsb_result,
                "external_providers": {
                    "abuseipdb": abuse_res,
                    "alienvault_otx": otx_res,
                },
            }
        )

# Register engine
engine_registry.register(URLEngine())
