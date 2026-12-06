import os
import threading
from unittest import mock

import pytest

from oauthlib.oauth2.rfc8628 import DevicePollStore


def make_store(tmp_path, clock, name="polls.json"):
    return DevicePollStore(str(tmp_path / name), clock=clock)


def test_constructor_rejects_bad_paths(tmp_path):
    clock = lambda: 0  # noqa: E731
    with pytest.raises(ValueError, match="path"):
        DevicePollStore(123, clock=clock)
    with pytest.raises(ValueError, match="path"):
        DevicePollStore(None, clock=clock)
    with pytest.raises(ValueError, match="path"):
        DevicePollStore("", clock=clock)


def test_constructor_rejects_non_callable_clock(tmp_path):
    with pytest.raises(ValueError, match="clock"):
        DevicePollStore(str(tmp_path / "polls.json"), clock=42)


def test_constructor_reports_unopenable_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        DevicePollStore(str(tmp_path / "missing" / "polls.json"), clock=lambda: 0)


def test_constructor_reports_nul_byte_as_oserror(tmp_path):
    with pytest.raises(OSError, match="null"):
        DevicePollStore("bad\x00path", clock=lambda: 0)


def test_instances_sharing_a_file_share_state(tmp_path):
    now = {"t": 0}
    path = str(tmp_path / "polls.json")
    first = DevicePollStore(path, clock=lambda: now["t"])
    first.issue("code", client_id="client", interval=5, expires_in=1800)

    second = DevicePollStore(path, clock=lambda: now["t"])
    assert second.poll("code", client_id="client") == "slow_down"

    now["t"] = 5
    assert second.poll("code", client_id="client") == "ok"


def test_state_survives_reopening(tmp_path):
    now = {"t": 0}
    path = str(tmp_path / "polls.json")
    store = DevicePollStore(path, clock=lambda: now["t"])
    store.issue("code", client_id="client", interval=5, expires_in=1800)
    now["t"] = 5
    assert store.poll("code", client_id="client") == "ok"

    reopened = DevicePollStore(path, clock=lambda: now["t"])
    now["t"] = 10
    assert reopened.poll("code", client_id="client") == "ok"


def test_poll_rules(tmp_path):
    now = {"t": 100}
    store = make_store(tmp_path, lambda: now["t"])
    store.issue("code", client_id="client", interval=5, expires_in=1800)

    assert store.poll("unknown", client_id="client") == "invalid_grant"
    assert store.poll("code", client_id="other") == "invalid_grant"

    # issue counts as a release
    assert store.poll("code", client_id="client") == "slow_down"
    now["t"] = 105
    assert store.poll("code", client_id="client") == "ok"

    # two releases for the same client are at least two seconds apart
    now["t"] = 107
    assert store.poll("code", client_id="client") == "slow_down"
    now["t"] = 110
    assert store.poll("code", client_id="client") == "ok"

    # expiration at exactly expires_in seconds after issuance
    now["t"] = 100 + 1800
    assert store.poll("code", client_id="client") == "expired_token"


def test_rejected_poll_does_not_change_waiting_time(tmp_path):
    now = {"t": 100}
    store = make_store(tmp_path, lambda: now["t"])
    store.issue("code", client_id="client", interval=5, expires_in=1800)

    assert store.poll("code", client_id="client") == "slow_down"
    now["t"] = 104
    # still too early, and this rejection must not reset anything
    assert store.poll("code", client_id="client") == "slow_down"
    now["t"] = 105
    assert store.poll("code", client_id="client") == "ok"


def test_client_interval_is_independent_of_codes(tmp_path):
    now = {"t": 100}
    store = make_store(tmp_path, lambda: now["t"])
    store.issue("a", client_id="client", interval=5, expires_in=1800)
    store.issue("b", client_id="client", interval=5, expires_in=1800)

    now["t"] = 105
    assert store.poll("a", client_id="client") == "ok"
    now["t"] = 106
    assert store.poll("b", client_id="client") == "slow_down"
    now["t"] = 107
    assert store.poll("b", client_id="client") == "ok"


def test_poll_is_thread_safe(tmp_path):
    now = {"t": 100}
    store = make_store(tmp_path, lambda: now["t"])
    store.issue("code", client_id="client", interval=5, expires_in=1800)
    now["t"] = 105

    results = []
    start = threading.Barrier(2)

    def worker():
        start.wait()
        results.append(store.poll("code", client_id="client"))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    # exactly one release is registered
    assert sorted(results) == ["ok", "slow_down"]
