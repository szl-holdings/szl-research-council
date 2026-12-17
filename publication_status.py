"""Process-local publication observation; not a durable trust root."""
import hashlib
import re
from threading import Lock


def verify_uploaded_bytes(commit, expected, read_at_revision):
    revision = getattr(commit, "oid", None)
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("UPLOAD_REVISION_MISSING")
    if read_at_revision(revision) != expected:
        raise ValueError("PUBLICATION_READBACK_MISMATCH")
    return revision, hashlib.sha256(expected).hexdigest()


class PublicationStatus:
    def __init__(self):
        self._lock = Lock()
        self._state = {"cycle": 0, "state": "not_started", "publication_ready": False}

    def begin(self, cycle):
        with self._lock:
            self._state = {"cycle": cycle, "state": "pending", "publication_ready": False}

    def verified(self, revision, digest):
        with self._lock:
            self._state.update(state="readback_verified", publication_ready=True,
                               revision=revision, sha256=digest)

    def failed(self):
        with self._lock:
            self._state = {"cycle": self._state["cycle"], "state": "failed",
                           "publication_ready": False}

    def snapshot(self):
        with self._lock:
            return dict(self._state)
