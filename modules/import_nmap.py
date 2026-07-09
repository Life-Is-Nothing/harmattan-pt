"""Import external nmap XML into engagement results."""
from __future__ import annotations

from modules.nmap_scanner import _parse_nmap_xml
from datetime import datetime


def import_nmap_xml(xml_text: str, target_label: str = "import") -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    if not xml_text or "<nmaprun" not in xml_text and "<nmaprun" not in xml_text.lower():
        # still try parse
        pass
    parsed = _parse_nmap_xml(xml_text, started, "import", target_label)
    parsed["imported"] = True
    return parsed
