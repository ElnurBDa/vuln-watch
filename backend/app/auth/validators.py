"""Email validation for auth — allows dev TLDs (.local, .internal) that EmailStr rejects."""

from typing import Annotated

from pydantic import AfterValidator


def _normalize_email(value: str) -> str:
    s = value.strip().lower()
    if len(s) > 254:
        raise ValueError("email too long")
    if s.count("@") != 1:
        raise ValueError("invalid email format")
    local, domain = s.split("@", 1)
    if not local or not domain:
        raise ValueError("invalid email format")
    for part in (local, domain):
        if any(c.isspace() for c in part):
            raise ValueError("invalid email format")
    return s


LooseEmail = Annotated[str, AfterValidator(_normalize_email)]
