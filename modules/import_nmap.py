"""Import external nmap XML into engagement results."""
from __future__ import annotations

from datetime import datetime

from modules.scan.nmap_mod import _parse as parse_nmap_xml


def import_nmap_xml(xml_text: str, target_label: str = "import") -> dict:
    started = datetime.now().isoformat(timespec="seconds")
    parsed = parse_nmap_xml(xml_text or "", started, "import", target_label)
    parsed["imported"] = True
    return parsed
