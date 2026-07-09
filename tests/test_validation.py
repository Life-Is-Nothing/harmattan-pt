import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.validation import ValidationError, validate_cidr, validate_target, validate_url


def test_ip():
    assert validate_target("10.0.0.1") == "10.0.0.1"


def test_cidr():
    assert "192.168.0.0/24" in validate_cidr("192.168.0.0/24")


def test_url():
    assert validate_url("example.com").startswith("https://")


def test_bad():
    try:
        validate_target("!!!")
        assert False
    except ValidationError:
        pass
