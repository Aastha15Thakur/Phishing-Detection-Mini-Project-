"""
email_features.py
===================
Email-specific structural feature extraction: embedded link discovery
and sender field parsing. Kept separate from generic text_features.py
since these are structural rather than keyword-pattern based.
"""
import re

URL_PATTERN = re.compile(r"https?://[^\s<>\"]+|www\.[^\s<>\"]+", re.IGNORECASE)


def extract_embedded_links(text: str) -> list:
    return URL_PATTERN.findall(text or "")


def parse_sender(sender_field: str) -> dict:
    """
    Parses a sender field like 'Bank Security <alerts@example.com>' into
    display name and email address parts.
    """
    sender_field = (sender_field or "").strip()
    match = re.match(r"^(.*?)<([^<>]+)>$", sender_field)
    if match:
        display_name = match.group(1).strip().strip('"')
        email_addr = match.group(2).strip()
    else:
        display_name = ""
        email_addr = sender_field
    return {"display_name": display_name, "email": email_addr}
