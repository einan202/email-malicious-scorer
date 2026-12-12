import re
from ipaddress import ip_address
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def normalize_host(value: str) -> str:
    host = value.strip().removesuffix(".").lower()
    address = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if "%" not in address:
        try:
            return str(ip_address(address))
        except ValueError:
            pass

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("Enter a hostname or IP address") from error

    if len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    ):
        raise ValueError("Enter a hostname or IP address")
    return host


Host = Annotated[str, Field(min_length=1, max_length=253), AfterValidator(normalize_host)]
AuthStatus = Literal["pass", "fail", "softfail", "unknown"]
WordingSignal = Literal["urgency", "credential_request"]
Category = Literal["authentication", "sender", "links", "attachments", "content"]
Verdict = Literal["low_risk", "suspicious", "malicious"]


class EvidenceModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class AuthenticationEvidence(EvidenceModel):
    dmarc: AuthStatus = "unknown"
    spf: AuthStatus = "unknown"
    dkim: AuthStatus = "unknown"


class LinkEvidence(EvidenceModel):
    target_host: Host
    displayed_host: Host | None = None


class AttachmentEvidence(EvidenceModel):
    filename: Annotated[str, Field(min_length=1, max_length=255)]
    media_type: Annotated[str, Field(min_length=1, max_length=127)] | None = None


class ScanRequest(EvidenceModel):
    sender_domain: Host
    reply_to_domain: Host | None = None
    authentication: AuthenticationEvidence = Field(default_factory=AuthenticationEvidence)
    links: list[LinkEvidence] = Field(default_factory=list, max_length=50)
    attachments: list[AttachmentEvidence] = Field(default_factory=list, max_length=5)
    wording_signals: list[WordingSignal] = Field(default_factory=list, max_length=2)


class Reason(BaseModel):
    code: str
    category: Category
    points: Annotated[int, Field(gt=0, le=100)]
    message: str


class ScanResponse(BaseModel):
    score: Annotated[int, Field(ge=0, le=100)]
    verdict: Verdict
    reasons: list[Reason]
    partial: bool = False
