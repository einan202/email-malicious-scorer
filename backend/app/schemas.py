from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

AuthStatus = Literal["pass", "fail", "softfail", "unknown"]
Category = Literal[
    "authentication", "sender", "links", "attachments", "content", "reputation", "blocklist"
]
Verdict = Literal["low_risk", "suspicious", "malicious"]

Domain = Annotated[str, Field(min_length=1, max_length=253)]
Address = Annotated[str, Field(min_length=1, max_length=320)]


class EvidenceModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Sender(EvidenceModel):
    email: Address
    name: Annotated[str, Field(max_length=200)] = ""
    domain: Domain


class AuthenticationEvidence(EvidenceModel):
    dmarc: AuthStatus = "unknown"
    spf: AuthStatus = "unknown"
    dkim: AuthStatus = "unknown"


class LinkEvidence(EvidenceModel):
    url: Annotated[str, Field(min_length=1, max_length=1000)]
    text: Annotated[str, Field(max_length=200)] = ""


class AttachmentEvidence(EvidenceModel):
    filename: Annotated[str, Field(min_length=1, max_length=255)]
    media_type: Annotated[str, Field(max_length=127)] | None = None
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None


class ScanRequest(EvidenceModel):
    message_id: Annotated[str, Field(min_length=1, max_length=200)]
    sender: Sender
    reply_to_domain: Domain | None = None
    subject: Annotated[str, Field(max_length=500)] = ""
    body_text: Annotated[str, Field(max_length=5000)] = ""
    urls: list[LinkEvidence] = Field(default_factory=list, max_length=50)
    attachments: list[AttachmentEvidence] = Field(default_factory=list, max_length=20)
    authentication: AuthenticationEvidence = Field(default_factory=AuthenticationEvidence)
    partial: bool = False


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
    banner: str | None = None  # PNG data URI for the card
