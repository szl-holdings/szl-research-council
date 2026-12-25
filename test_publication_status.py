import ast
import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from publication_status import PublicationStatus, ProcessReceiptChain, verify_uploaded_bytes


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


class ProcessChainTests(unittest.TestCase):
    ROLE = "szl-research-council"

    def row(self, cycle, previous, pub="test-key"):
        row = {"schema": "szl.officer/v1", "officer": self.ROLE,
               "cycle": cycle, "prev_sha256": previous, "khipu_public_key": pub,
               "findings": [], "timestamp_utc": "2026-01-01T00:00:00Z"}
        row["row_sha256"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
        row["khipu_signature"] = "synthetic-not-a-signature"
        return json.dumps(row, indent=2).encode(), row["row_sha256"]

    def test_restart_does_not_reuse_filename(self):
        paths = []
        for key in ("process-one", "process-two"):
            chain = ProcessReceiptChain(self.ROLE)
            payload, row_digest = self.row(1, chain.previous, key)
            chain.stage(1, payload)
            def upload(path, data):
                self.assertEqual(path, f"officers/{self.ROLE}-{hashlib.sha256(data).hexdigest()}.json")
                paths.append(path)
                return SimpleNamespace(oid="a" * 40)
            chain.deliver(upload, lambda rev, path: payload)
            self.assertEqual(chain.previous, row_digest)
        self.assertNotEqual(paths[0], paths[1])

    def test_upload_failure_preserves_pending_and_predecessor(self):
        chain = ProcessReceiptChain(self.ROLE)
        payload, row_digest = self.row(1, chain.previous)
        chain.stage(1, payload)
        attempts = []
        def failed(path, data):
            attempts.append((path, data))
            raise OSError("synthetic upload failure")
        with self.assertRaises(OSError):
            chain.deliver(failed, lambda rev, path: self.fail("read before upload"))
        self.assertEqual(chain.previous, "0" * 64)
        self.assertEqual(chain.pending_cycle, 1)
        with self.assertRaisesRegex(RuntimeError, "PUBLICATION_PENDING"):
            chain.stage(2, payload)
        def retry(path, data):
            attempts.append((path, data))
            return SimpleNamespace(oid="a" * 40)
        chain.deliver(retry, lambda rev, path: payload)
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual(chain.previous, row_digest)
        self.assertIsNone(chain.pending_cycle)

    def test_uncertain_readback_retries_exact_same_path(self):
        chain = ProcessReceiptChain(self.ROLE)
        payload, row_digest = self.row(1, chain.previous)
        uploads = []
        def upload(path, data):
            uploads.append((path, data))
            return SimpleNamespace(oid="a" * 40)
        chain.stage(1, payload)
        with self.assertRaisesRegex(ValueError, "PUBLICATION_READBACK_MISMATCH"):
            chain.deliver(upload, lambda rev, path: b"wrong")
        self.assertEqual(chain.previous, "0" * 64)
        self.assertEqual(chain.pending_cycle, 1)
        chain.deliver(upload, lambda rev, path: payload)
        self.assertEqual(uploads[0], uploads[1])
        self.assertEqual(chain.previous, row_digest)
        next_payload, next_row = self.row(2, chain.previous)
        chain.stage(2, next_payload)
        chain.deliver(upload, lambda rev, path: next_payload)
        self.assertNotEqual(uploads[1][0], uploads[2][0])
        self.assertEqual(chain.previous, next_row)

    def test_wrong_predecessor_and_digest_rejected(self):
        chain = ProcessReceiptChain(self.ROLE)
        wrong, _ = self.row(1, "b" * 64)
        with self.assertRaisesRegex(ValueError, "RECEIPT_CHAIN_MISMATCH"):
            chain.stage(1, wrong)
        payload, _ = self.row(1, chain.previous)
        obj = json.loads(payload)
        obj["findings"] = [{"tampered": True}]
        with self.assertRaisesRegex(ValueError, "RECEIPT_DIGEST_MISMATCH"):
            chain.stage(1, json.dumps(obj).encode())
        self.assertIsNone(chain.pending_cycle)
        self.assertEqual(chain.previous, "0" * 64)


class AppLoopWiringTest(unittest.TestCase):
    def test_real_loop_retries_pending_then_advances(self):
        # Extract only loop(); importing app.py would start its live publisher.
        tree = ast.parse(Path(__file__).with_name("app.py").read_text())
        loop = next(x for x in tree.body if isinstance(x, ast.FunctionDef) and x.name == "loop")
        code = compile(ast.Module(body=[loop], type_ignores=[]), "app-loop", "exec")
        chain = ProcessReceiptChain("szl-research-council")
        publication = PublicationStatus()
        attempts, states, duties, blobs = [], [], [], {}
        class StopLoop(Exception):
            pass
        def duty():
            duties.append(1)
            return [{"surface": "synthetic"}]
        def upload_file(*, path_or_fileobj, path_in_repo, repo_id, repo_type):
            self.assertEqual((repo_id, repo_type), ("fixture", "dataset"))
            attempts.append((path_in_repo, path_or_fileobj))
            if len(attempts) == 1:
                raise OSError("synthetic failure")
            blobs[path_in_repo] = path_or_fileobj
            return SimpleNamespace(oid="a" * 40)
        def download(*, filename, revision, **kwargs):
            self.assertEqual(revision, "a" * 40)
            return filename
        def sleep(_):
            states.append((publication.snapshot(), chain.previous))
            if len(states) == 3:
                raise StopLoop()
        fake_time = SimpleNamespace(time=lambda: 0, strftime=lambda *a: "2026-01-01T00:00:00Z",
                                    gmtime=lambda: None, sleep=sleep)
        ns = dict(chain=chain, publication=publication, count=[0], CYCLE=86400,
                  ROLE="szl-research-council", pub="fixture-key", DS="fixture", TOK="",
                  key=SimpleNamespace(sign=lambda _: b"fixture"), do_duty=duty,
                  hashlib=hashlib, json=json, time=fake_time,
                  api=SimpleNamespace(upload_file=upload_file), hf_hub_download=download,
                  Path=lambda name: SimpleNamespace(read_bytes=lambda: blobs[name]), print=lambda *a, **k: None)
        exec(code, ns)
        with self.assertRaises(StopLoop):
            ns["loop"]()
        self.assertEqual(len(duties), 2)
        self.assertEqual(attempts[0], attempts[1])
        self.assertNotEqual(attempts[1][0], attempts[2][0])
        self.assertFalse(states[0][0]["publication_ready"])
        self.assertEqual(states[0][1], "0" * 64)
        self.assertTrue(states[1][0]["publication_ready"])
        self.assertEqual(json.loads(attempts[2][1])["prev_sha256"], states[1][1])
        self.assertEqual(ns["count"], [2])
