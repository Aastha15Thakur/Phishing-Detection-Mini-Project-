"""
url_features.py
=================
PASSIVE, static feature extraction from a URL string. Does not fetch,
crawl, or probe the destination in any way - it only parses the string.
"""
import re
from urllib.parse import urlparse, unquote

IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
ENCODED_CHAR_PATTERN = re.compile(r"%[0-9A-Fa-f]{2}")


def extract_url_features(url: str) -> dict:
    url = (url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", url):
        parse_target = "http://" + url
    else:
        parse_target = url

    parsed = urlparse(parse_target)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    domain_parts = hostname.split(".") if hostname else []
    num_subdomains = max(0, len(domain_parts) - 2)
    tld = domain_parts[-1].lower() if domain_parts else ""

    decoded_url = unquote(url)

    return {
        "url_length": len(url),
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": url.count("."),
        "num_subdomains": num_subdomains,
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_special_chars": len(re.findall(r"[^a-zA-Z0-9./:_\-?=&%]", url)),
        "has_at_symbol": "@" in url,
        "is_ip_address": bool(IP_PATTERN.match(hostname)),
        "uses_https": parsed.scheme == "https",
        "tld": tld,
        "hostname": hostname,
        "path": path,
        "query": query,
        "has_encoded_chars": bool(ENCODED_CHAR_PATTERN.search(url)),
        "is_punycode": hostname.lower().startswith("xn--") or ".xn--" in hostname.lower(),
        "decoded_differs_from_display": decoded_url != url,
        "path_depth": len([p for p in path.split("/") if p]),
        "query_param_count": query.count("&") + (1 if query else 0),
    }
