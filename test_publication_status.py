import hashlib
import unittest
from types import SimpleNamespace
from publication_status import PublicationStatus, verify_uploaded_bytes


class PublicationTests(unittest.TestCase):
    def test_start_and_pending_fail_closed(self):
        state = PublicationStatus()
        self.assertFalse(state.snapshot()["publication_ready"])
        state.begin(1)
        self.assertFalse(state.snapshot()["publication_ready"])

    def test_exact_immutable_readback(self):
        rev = "a" * 40
        revision, digest = verify_uploaded_bytes(SimpleNamespace(oid=rev), b"receipt",
                                                lambda r: b"receipt" if r == rev else b"wrong")
        state = PublicationStatus()
        state.begin(1)
        state.verified(revision, digest)
        self.assertTrue(state.snapshot()["publication_ready"])
        self.assertEqual(state.snapshot()["sha256"], hashlib.sha256(b"receipt").hexdigest())
        state.begin(2)
        self.assertFalse(state.snapshot()["publication_ready"])
        self.assertNotIn("sha256", state.snapshot())

    def test_mismatch(self):
        with self.assertRaisesRegex(ValueError, "PUBLICATION_READBACK_MISMATCH"):
            verify_uploaded_bytes(SimpleNamespace(oid="b" * 40), b"receipt", lambda r: b"wrong")

    def test_missing_or_mutable_revision(self):
        for oid in (None, "main", "short"):
            with self.subTest(oid=oid), self.assertRaisesRegex(ValueError, "UPLOAD_REVISION_MISSING"):
                verify_uploaded_bytes(SimpleNamespace(oid=oid), b"receipt", lambda r: b"receipt")

    def test_failed_readback_resets_state(self):
        state = PublicationStatus()
        state.begin(1)
        state.verified("a" * 40, "b" * 64)
        state.failed()
        self.assertEqual(state.snapshot(), {"cycle": 1, "state": "failed", "publication_ready": False})
