from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from main import create_app
from store import IdempotencyStore


def sign_payload(raw_body: bytes, secret: str, timestamp: int) -> str:
    signed = f"{timestamp}.".encode("utf-8") + raw_body
    sig = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"


def test_valid_webhook_processed_and_persisted(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000
    handled: list[str] = []
    db_path = tmp_path / "events.db"

    app = create_app(
        signing_secrets=[secret],
        db_path=db_path,
        now_fn=lambda: now,
        event_handler=lambda evt: handled.append(str(evt["id"])),
    )
    client = TestClient(app)

    raw_body = b'{"id": "evt_001", "type": "invoice.paid", "amount": 5000}'
    sig_header = sign_payload(raw_body, secret, now)

    res = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": sig_header, "content-type": "application/json"},
    )

    assert res.status_code == 200
    assert res.json() == {"status": "processed", "event_id": "evt_001"}
    assert handled == ["evt_001"]

    row = IdempotencyStore(db_path).get_event("evt_001")
    assert row is not None
    assert row["status"] == "completed"


def test_tampered_body_rejected(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000
    handled: list[str] = []

    app = create_app(
        signing_secrets=[secret],
        db_path=tmp_path / "events.db",
        now_fn=lambda: now,
        event_handler=lambda evt: handled.append(str(evt["id"])),
    )
    client = TestClient(app)

    original = b'{"id":"evt_002","type":"invoice.paid","amount":5000}'
    tampered = b'{"id":"evt_002","type":"invoice.paid","amount":9999}'
    sig_header = sign_payload(original, secret, now)

    res = client.post(
        "/webhooks/stripe",
        content=tampered,
        headers={"stripe-signature": sig_header},
    )

    assert res.status_code == 400
    assert handled == []


def test_expired_and_future_timestamps_rejected(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000

    app = create_app(
        signing_secrets=[secret],
        db_path=tmp_path / "events.db",
        tolerance_seconds=300,
        now_fn=lambda: now,
    )
    client = TestClient(app)
    raw_body = b'{"id":"evt_003","type":"charge.succeeded"}'

    for bad_ts in (now - 301, now + 301):
        sig_header = sign_payload(raw_body, secret, bad_ts)
        res = client.post(
            "/webhooks/stripe",
            content=raw_body,
            headers={"stripe-signature": sig_header},
        )
        assert res.status_code == 400


def test_duplicate_event_ignored_idempotently(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    clock = [1_700_000_000]
    handled: list[str] = []

    app = create_app(
        signing_secrets=[secret],
        db_path=tmp_path / "events.db",
        now_fn=lambda: clock[0],
        event_handler=lambda evt: handled.append(str(evt["id"])),
    )
    client = TestClient(app)
    raw_body = b'{"id":"evt_dup_01","type":"payment_intent.succeeded"}'

    r1 = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": sign_payload(raw_body, secret, clock[0])},
    )
    assert r1.status_code == 200
    assert r1.json()["status"] == "processed"

    # Simulate Stripe retry 15 seconds later with a fresh valid signature
    clock[0] += 15
    r2 = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": sign_payload(raw_body, secret, clock[0])},
    )
    assert r2.status_code == 200
    assert r2.json() == {"status": "duplicate_ignored", "event_id": "evt_dup_01"}
    assert handled == ["evt_dup_01"]


def test_secret_rotation_multiple_v1_signatures(tmp_path: Path) -> None:
    old_secret = "whsec_old"
    new_secret = "whsec_new"
    now = 1_700_000_000

    app = create_app(
        signing_secrets=[new_secret, old_secret],
        db_path=tmp_path / "events.db",
        now_fn=lambda: now,
    )
    client = TestClient(app)
    raw_body = b'{"id":"evt_rot_01","type":"customer.subscription.updated"}'

    signed = f"{now}.".encode("utf-8") + raw_body
    valid_old_sig = hmac.new(old_secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    header = f"t={now},v1=000000invalid,v1={valid_old_sig}"

    res = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": header},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "processed"


def test_failed_handler_marks_failed_and_allows_safe_retry(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    clock = [1_700_000_000]
    db_path = tmp_path / "events.db"
    attempts = [0]

    def flaky_handler(evt: dict[str, object]) -> None:
        attempts[0] += 1
        if attempts[0] == 1:
            raise RuntimeError("Downstream CRM timeout")

    app = create_app(
        signing_secrets=[secret],
        db_path=db_path,
        now_fn=lambda: clock[0],
        event_handler=flaky_handler,
    )
    client = TestClient(app)
    raw_body = b'{"id":"evt_flaky_01","type":"invoice.payment_succeeded"}'

    r1 = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": sign_payload(raw_body, secret, clock[0])},
    )
    assert r1.status_code == 500
    row_failed = IdempotencyStore(db_path).get_event("evt_flaky_01")
    assert row_failed is not None
    assert row_failed["status"] == "failed"
    assert "Downstream CRM timeout" in str(row_failed["error_message"])

    clock[0] += 20
    r2 = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": sign_payload(raw_body, secret, clock[0])},
    )
    assert r2.status_code == 200
    assert r2.json()["status"] == "processed"
    row_done = IdempotencyStore(db_path).get_event("evt_flaky_01")
    assert row_done is not None
    assert row_done["status"] == "completed"
    assert row_done["error_message"] is None
    assert attempts[0] == 2


def test_stale_processing_lease_reclaimed(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    clock = [1_700_000_000]
    store = IdempotencyStore(tmp_path / "events.db", stale_lease_seconds=300)

    # Simulate a previous worker claiming the event and crashing before completion
    outcome, _ = store.claim_event("evt_crash_01", "invoice.paid", now=clock[0])
    assert outcome == "claimed"

    # Retry arrives after stale lease timeout (> 300s)
    clock[0] += 301
    handled: list[str] = []
    app = create_app(
        signing_secrets=[secret],
        store=store,
        now_fn=lambda: clock[0],
        event_handler=lambda evt: handled.append(str(evt["id"])),
    )
    client = TestClient(app)
    raw_body = json.dumps({"id": "evt_crash_01", "type": "invoice.paid"}).encode("utf-8")

    res = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": sign_payload(raw_body, secret, clock[0])},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "processed"
    assert handled == ["evt_crash_01"]


def test_oversized_payload_rejected_413(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000

    app = create_app(
        signing_secrets=[secret],
        db_path=tmp_path / "events.db",
        max_body_bytes=100,
        now_fn=lambda: now,
    )
    client = TestClient(app)
    big_body = b'{"id":"evt_big","type":"x","pad":"' + (b"a" * 200) + b'"}'

    res = client.post(
        "/webhooks/stripe",
        content=big_body,
        headers={"stripe-signature": sign_payload(big_body, secret, now)},
    )
    assert res.status_code == 413


def test_duplicate_timestamp_header_rejected(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000

    app = create_app(
        signing_secrets=[secret],
        db_path=tmp_path / "events.db",
        now_fn=lambda: now,
    )
    client = TestClient(app)
    raw_body = b'{"id":"evt_smug_01","type":"invoice.paid"}'
    sig = sign_payload(raw_body, secret, now).split(",v1=")[1]
    smuggled_header = f"t={now},t={now},v1={sig}"

    res = client.post(
        "/webhooks/stripe",
        content=raw_body,
        headers={"stripe-signature": smuggled_header},
    )
    assert res.status_code == 400


def test_in_progress_event_returns_409_not_200(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000
    store = IdempotencyStore(tmp_path / "events.db", stale_lease_seconds=300)
    outcome, _ = store.claim_event("evt_inflight_01", "invoice.paid", now=now)
    assert outcome == "claimed"

    app = create_app(
        signing_secrets=[secret],
        store=store,
        now_fn=lambda: now + 10,
    )
    raw_body = b'{"id":"evt_inflight_01","type":"invoice.paid"}'
    with TestClient(app) as client:
        res = client.post(
            "/webhooks/stripe",
            content=raw_body,
            headers={"stripe-signature": sign_payload(raw_body, secret, now + 10)},
        )
    assert res.status_code == 409


def test_stale_worker_cannot_overwrite_reclaimed_lease(tmp_path: Path) -> None:
    store = IdempotencyStore(tmp_path / "events.db", stale_lease_seconds=300)

    outcome_a, token_a = store.claim_event("evt_fence_01", "invoice.paid", now=1_700_000_000)
    assert outcome_a == "claimed"
    assert token_a is not None

    outcome_b, token_b = store.claim_event("evt_fence_01", "invoice.paid", now=1_700_000_301)
    assert outcome_b == "claimed"
    assert token_b is not None
    assert token_b != token_a

    assert store.mark_failed("evt_fence_01", token_a, "stale error", now=1_700_000_302) is False
    assert store.mark_completed("evt_fence_01", token_a, now=1_700_000_302) is False

    row_mid = store.get_event("evt_fence_01")
    assert row_mid is not None
    assert row_mid["status"] == "processing"
    assert row_mid["claim_token"] == token_b

    assert store.mark_completed("evt_fence_01", token_b, now=1_700_000_303) is True
    row_final = store.get_event("evt_fence_01")
    assert row_final is not None
    assert row_final["status"] == "completed"
    assert row_final["claim_token"] is None


def test_concurrent_duplicate_requests_run_handler_once(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000
    handled: list[str] = []
    lock = threading.Lock()

    def slow_handler(evt: dict[str, object]) -> None:
        time.sleep(0.05)
        with lock:
            handled.append(str(evt["id"]))

    app = create_app(
        signing_secrets=[secret],
        db_path=tmp_path / "events.db",
        now_fn=lambda: now,
        event_handler=slow_handler,
    )
    raw_body = b'{"id":"evt_race_01","type":"invoice.paid"}'
    sig_header = sign_payload(raw_body, secret, now)

    def send(_: int) -> tuple[int, dict[str, object]]:
        with TestClient(app) as client:
            res = client.post(
                "/webhooks/stripe",
                content=raw_body,
                headers={"stripe-signature": sig_header},
            )
            return res.status_code, res.json()

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(send, range(5)))

    assert handled == ["evt_race_01"]
    processed = [r for r in results if r[0] == 200 and r[1].get("status") == "processed"]
    rejected_or_dup = [
        r
        for r in results
        if r[0] == 409 or (r[0] == 200 and r[1].get("status") == "duplicate_ignored")
    ]
    assert len(processed) == 1
    assert len(rejected_or_dup) == 4


def test_signature_header_dos_and_non_ascii_timestamp_rejected(tmp_path: Path) -> None:
    secret = "whsec_test_primary"
    now = 1_700_000_000
    app = create_app(
        signing_secrets=[secret],
        db_path=tmp_path / "events.db",
        now_fn=lambda: now,
    )
    raw_body = b'{"id":"evt_hdr_01","type":"invoice.paid"}'
    valid_sig = sign_payload(raw_body, secret, now).split(",v1=")[1]

    bad_headers = [
        f"t={now}," + ",".join([f"v1={valid_sig}"] * 11),
        f"t=1_700_000_000,v1={valid_sig}",
        f"t=+{now},v1={valid_sig}",
    ]
    with TestClient(app) as client:
        for hdr in bad_headers:
            res = client.post(
                "/webhooks/stripe",
                content=raw_body,
                headers={"stripe-signature": hdr},
            )
            assert res.status_code == 400