"""
oauthlib.oauth2.rfc8628.poll_store
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A small, file backed store used to keep track of RFC8628 device code
polling attempts.

The store is intentionally process agnostic: several ``oauthlib`` server
processes may point at the same file and observe the same polling state.
"""

import json
import os
import threading
from contextlib import contextmanager

try:  # pragma: no cover - platform dependent
    import fcntl
except ImportError:  # pragma: no cover - platform dependent
    fcntl = None


# ``flock`` protects different file descriptions across processes, while this
# process wide lock also serializes threads using separate descriptions.
_thread_locks = {}
_thread_locks_guard = threading.Lock()


def _get_thread_lock(path):
    key = os.path.abspath(path)
    with _thread_locks_guard:
        return _thread_locks.setdefault(key, threading.Lock())


class DevicePollStore:
    """Persist RFC8628 device-code polling state in a local file.

    ``path`` must be a non-empty local file path string.  ``clock`` is a
    callable taking no arguments and returning the current time in
    non-negative integer seconds.

    Every :class:`DevicePollStore` pointing at the same ``path`` shares the
    stored state, including instances created in other processes and
    instances created after a restart.  The file is created if it does not
    already exist.

    A record is kept for every issued device code (owner, interval and
    expiration) as well as the time of the last release for every client, so
    the same code and the same client both respect their waiting periods.
    """

    #: Minimum delay, in seconds, between two releases for the same client.
    client_interval = 2

    def __init__(self, path, *, clock):
        if not isinstance(path, str) or not path:
            raise ValueError("path must be a non-empty string")
        if not callable(clock):
            raise ValueError("clock must be callable")

        self._path = path
        self._clock = clock
        self._thread_lock = _get_thread_lock(path)

        # Make sure the file can be opened at construction time.  Any
        # problem opening it is reported as an OSError.
        try:
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
        except ValueError as error:
            # e.g. a path containing a NUL byte
            raise OSError(str(error)) from error
        else:
            os.close(fd)

    @contextmanager
    def _locked(self):
        with self._thread_lock:
            fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                yield fd
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    @staticmethod
    def _empty():
        return {"codes": {}, "clients": {}}

    def _read(self, fd):
        os.lseek(fd, 0, os.SEEK_SET)
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8")

        if not raw.strip():
            return self._empty()

        try:
            data = json.loads(raw)
        except ValueError:
            return self._empty()
        if not isinstance(data, dict):
            return self._empty()
        data.setdefault("codes", {})
        data.setdefault("clients", {})
        return data

    def _write(self, fd, data):
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)

    def issue(self, device_code, *, client_id, interval, expires_in):
        """Remember a freshly issued device code.

        The code belongs to ``client_id``, may be polled no more often than
        ``interval`` seconds, and expires ``expires_in`` seconds after
        issuance.
        """
        now = self._clock()
        with self._locked() as fd:
            data = self._read(fd)
            data["codes"][device_code] = {
                "client_id": client_id,
                "interval": interval,
                "issued_at": now,
                "expires_at": now + expires_in,
                "last_release": None,
            }
            self._write(fd, data)

    def poll(self, device_code, *, client_id):
        """Check a poll request and atomically register a release.

        Returns one of ``"ok"``, ``"invalid_grant"``, ``"expired_token"`` or
        ``"slow_down"``.  Only ``"ok"`` updates the stored timestamps; a
        rejected poll does not change any waiting period.
        """
        now = self._clock()
        with self._locked() as fd:
            data = self._read(fd)
            record = data["codes"].get(device_code)

            if record is None:
                return "invalid_grant"
            if record.get("client_id") != client_id:
                return "invalid_grant"
            if now >= record["expires_at"]:
                return "expired_token"

            last_release = record.get("last_release")
            if last_release is None:
                last_release = record["issued_at"]
            if now - last_release < record["interval"]:
                return "slow_down"

            client_key = str(client_id)
            client_last_release = data["clients"].get(client_key)
            if (
                client_last_release is not None
                and now - client_last_release < self.client_interval
            ):
                return "slow_down"

            # A release counts towards both waiting periods at once, even if
            # the caller's ``post_token`` validator later reports
            # ``authorization_pending``.
            record["last_release"] = now
            data["clients"][client_key] = now
            self._write(fd, data)
            return "ok"
