from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Sequence


class WebhookVerificationError(Exception):
    """Base error for Stripe webhook verification failures."""


class MalformedSignatureHeaderError(WebhookVerificationError):
    """Raised when the Stripe-Signature header is missing or malformed."""


class TimestampToleranceError(WebhookVerificationError):
    """Raised when the webhook timestamp is outside the allowed tolerance window."""


class InvalidSignatureError(WebhookVerificationError):
    """Raised when none of the v1 signatures match the raw payload."""


def parse_signature_header(
    header: str,
    *,
    max_header_bytes: int = 8192,
    max_signatures: int = 10,
) -> tuple[int, list[str]]:
    """
    Parse Stripe-Signature header format: 't=<unix_ts>,v1=<hex>,v1=<hex2>'.

    Enforces header size and signature count caps, rejects duplicate 't' keys,
    and requires strictly ASCII unsigned digits for timestamps.
    """
    if not header or not header.strip():
        raise MalformedSignatureHeaderError("Missing Stripe-Signature header.")
    if len(header.encode("utf-8")) > max_header_bytes:
        raise MalformedSignatureHeaderError("Stripe-Signature header exceeds maximum size.")

    timestamp: int | None = None
    v1_signatures: list[str] = []

    for part in header.split(","):
        item = part.strip()
        if not item:
            continue
        if "=" not in item:
            raise MalformedSignatureHeaderError("Malformed segment in Stripe-Signature header.")

        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()

        if key == "t":
            if timestamp is not None:
                raise MalformedSignatureHeaderError("Duplicate timestamp ('t') in Stripe-Signature header.")
            if not value.isascii() or not value.isdigit():
                raise MalformedSignatureHeaderError("Invalid timestamp in Stripe-Signature header.")
            timestamp = int(value)
        elif key == "v1":
            if value:
                v1_signatures.append(value)
                if len(v1_signatures) > max_signatures:
                    raise MalformedSignatureHeaderError("Too many v1 signatures in Stripe-Signature header.")

    if timestamp is None:
        raise MalformedSignatureHeaderError("Missing timestamp ('t') in Stripe-Signature header.")
    if not v1_signatures:
        raise MalformedSignatureHeaderError("Missing v1 signature in Stripe-Signature header.")

    return timestamp, v1_signatures


def verify_stripe_signature(
    raw_payload: bytes,
    sig_header: str,
    secrets: str | Sequence[str],
    *,
    tolerance_seconds: int = 300,
    now: int | None = None,
    max_header_bytes: int = 8192,
    max_signatures: int = 10,
) -> int:
    """
    Verify a Stripe webhook signature against the exact raw request bytes.

    Returns the verified Unix timestamp on success.
    Raises a subclass of WebhookVerificationError on any failure.
    """
    if not isinstance(raw_payload, bytes):
        raise TypeError("raw_payload must be raw bytes, never parsed JSON or str.")
    if tolerance_seconds <= 0:
        raise ValueError("tolerance_seconds must be a positive integer.")

    raw_secrets = [secrets] if isinstance(secrets, str) else list(secrets)
    secret_list = [s for s in raw_secrets if s]
    if not secret_list:
        raise ValueError("At least one non-empty webhook signing secret is required.")

    timestamp, v1_signatures = parse_signature_header(
        sig_header,
        max_header_bytes=max_header_bytes,
        max_signatures=max_signatures,
    )

    current_time = int(time.time()) if now is None else now
    if abs(current_time - timestamp) > tolerance_seconds:
        raise TimestampToleranceError(
            f"Webhook timestamp outside {tolerance_seconds}s tolerance window."
        )

    signed_payload = f"{timestamp}.".encode("utf-8") + raw_payload

    matched = False
    for secret in secret_list:
        expected_sig = hmac.new(
            secret.encode("utf-8"),
            signed_payload,
            hashlib.sha256,
        ).hexdigest()
        for candidate in v1_signatures:
            if hmac.compare_digest(expected_sig, candidate):
                matched = True

    if not matched:
        raise InvalidSignatureError("No valid v1 signature matched the payload.")

    return timestamp