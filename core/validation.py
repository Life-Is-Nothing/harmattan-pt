"""Input validation — anti command injection."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


class ValidationError(ValueError):
    def __init__(self, message: str, code: str = "invalid_input"):
        super().__init__(message)
        self.message = message
        self.code = code


def validate_ip(value: str) -> str:
    value = (value or "").strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as e:
        raise ValidationError(f"IP invalide: {value}", "invalid_ip") from e


def validate_cidr(value: str) -> str:
    value = (value or "").strip()
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as e:
        raise ValidationError(f"CIDR invalide: {value}", "invalid_cidr") from e
    if net.num_addresses > 65536:
        raise ValidationError("Subnet trop large (max /16).", "subnet_too_large")
    return str(net)


def validate_hostname(value: str) -> str:
    value = (value or "").strip().rstrip(".")
    if not value or not _HOSTNAME_RE.match(value):
        raise ValidationError(f"Hostname invalide: {value}", "invalid_hostname")
    return value


def validate_domain(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if not value or not _DOMAIN_RE.match(value):
        raise ValidationError(f"Domaine invalide: {value}", "invalid_domain")
    return value


def validate_target(value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValidationError("Cible manquante.", "missing_target")
    if "/" in value and not value.startswith("http"):
        return validate_cidr(value)
    try:
        return validate_ip(value)
    except ValidationError:
        pass
    return validate_hostname(value)


def validate_url(value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValidationError("URL manquante.", "missing_url")
    if not value.startswith(("http://", "https://")):
        value = "https://" + value
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValidationError(f"URL invalide: {value}", "invalid_url")
    # block credentials in URL and weird schemes
    if "@" in parsed.netloc and parsed.username:
        raise ValidationError("Credentials dans URL non autorisés.", "invalid_url")
    host = parsed.hostname or ""
    if not host:
        raise ValidationError("Host manquant dans URL.", "invalid_url")
    return value


def validate_port(value) -> int:
    try:
        p = int(value)
    except (TypeError, ValueError) as e:
        raise ValidationError("Port invalide.", "invalid_port") from e
    if p < 1 or p > 65535:
        raise ValidationError("Port hors plage.", "invalid_port")
    return p


def safe_shell_token(value: str, max_len: int = 128) -> str:
    value = (value or "").strip()
    if not value or len(value) > max_len:
        raise ValidationError("Valeur invalide.", "invalid_token")
    if re.search(r"[;|&`$(){}<>\\\n\r]", value):
        raise ValidationError("Caractères interdits.", "forbidden_chars")
    return value
