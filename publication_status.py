"""Process-local publication observation; not a durable trust root."""
import hashlib
import json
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


class ProcessReceiptChain:
    """One process/key's observed chain, with an immutable pending retry.

    A failed or uncertain upload is not permission to advance the predecessor.
    Retry the *same bytes* at their content-addressed path until readback works.
    This state is process-local: restarts intentionally start a new key/chain.
    """
    def __init__(self, role):
        if not isinstance(role, str) or not re.fullmatch(r"[a-z0-9-]+", role):
            raise ValueError("INVALID_OFFICER_ROLE")
        self._role = role
        self._pending = None
        self.previous = "0" * 64

    @property
    def pending_cycle(self):
        return None if self._pending is None else self._pending[0]

    def stage(self, cycle, payload):
        if self._pending is not None:
            raise RuntimeError("PUBLICATION_PENDING")
        if type(cycle) is not int or cycle < 1 or type(payload) is not bytes:
            raise ValueError("INVALID_RECEIPT")
        row = json.loads(payload)
        if (not isinstance(row, dict) or row.get("officer") != self._role
                or row.get("cycle") != cycle or row.get("prev_sha256") != self.previous):
            raise ValueError("RECEIPT_CHAIN_MISMATCH")
        unsigned = {k: v for k, v in row.items() if k not in ("row_sha256", "khipu_signature")}
        row_digest = hashlib.sha256(json.dumps(unsigned, sort_keys=True).encode()).hexdigest()
        if row.get("row_sha256") != row_digest:
            raise ValueError("RECEIPT_DIGEST_MISMATCH")
        digest = hashlib.sha256(payload).hexdigest()
        path = f"officers/{self._role}-{digest}.json"
        self._pending = (cycle, payload, path, row_digest)

    def deliver(self, upload, read_at_revision):
        if self._pending is None:
            raise RuntimeError("NO_PENDING_PUBLICATION")
        _, payload, path, row_digest = self._pending
        commit = upload(path, payload)
        revision, digest = verify_uploaded_bytes(
            commit, payload, lambda rev: read_at_revision(rev, path))
        self.previous = row_digest
        self._pending = None
        return revision, digest
