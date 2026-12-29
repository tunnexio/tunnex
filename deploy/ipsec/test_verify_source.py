import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
import urllib.error

spec = importlib.util.spec_from_file_location("verify_source", Path(__file__).with_name("verify_source.py"))
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)

class SourceVerificationTest(unittest.TestCase):
    def archive(self, entries):
        target = self.root / "source.tar.gz"
        with tarfile.open(target, "w:gz") as archive:
            for name, kind, size in entries:
                item = tarfile.TarInfo(name)
                item.type = kind
                item.size = size
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    item.linkname = "/tmp/escape"
                archive.addfile(item, io.BytesIO(b"x" * size) if kind == tarfile.REGTYPE else None)
        return target
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
    def test_changed_archive_refused_before_signature_or_extraction(self):
        path = self.root / "bad.tar.gz"
        path.write_bytes(b"untrusted bytes")
        with self.assertRaises(source.InvalidSource):
            source.verify_digest(path)
    def test_archive_layout(self):
        source.verify_archive_layout(self.archive([("strongswan-6.1.0/file", tarfile.REGTYPE, 1)]))
        for entries in [
            [("../escape",tarfile.REGTYPE,1)],
            [("/strongswan-6.1.0/file",tarfile.REGTYPE,1)],
            [("strongswan-6.1.0/../escape",tarfile.REGTYPE,1)],
            [("strongswan-6.1.0/link",tarfile.SYMTYPE,0)],
            [("strongswan-6.1.0/link",tarfile.LNKTYPE,0)],
            [("strongswan-6.1.0/device",tarfile.CHRTYPE,0)],
            [("strongswan-6.1.0/file",tarfile.REGTYPE,1)]*2,
        ]:
            with self.subTest(entries=entries), self.assertRaises(source.InvalidSource):
                source.verify_archive_layout(self.archive(entries))
    def test_signature_status_exact_identity(self):
        valid = "[GNUPG:] VALIDSIG " + source.FINGERPRINT + " 2026-01-01 1 0 4 0 1 10 00 " + source.FINGERPRINT + "\n"
        self.assertTrue(source.valid_signature_status(valid))
        for status in ["",valid.replace(source.FINGERPRINT,"0"*40),valid+valid,valid+"[GNUPG:] BADSIG wrong\n",valid+"[GNUPG:] EXPKEYSIG wrong\n"]:
            self.assertFalse(source.valid_signature_status(status))

    def fake_opener(self, outcomes):
        calls = []
        class Response(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *exc): self.close()
        def opener(url, timeout):
            calls.append(url)
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return Response(outcome)
        return opener, calls
    def test_download_retries_network_errors_then_succeeds(self):
        archive = self.root / source.ARCHIVE
        slept = []
        opener, calls = self.fake_opener([urllib.error.URLError("down"), TimeoutError(), b"bytes"])
        source.download(archive, opener=opener, sleep=slept.append)
        self.assertEqual(archive.read_bytes(), b"bytes")
        self.assertEqual(slept, list(source.RETRY_DELAYS))
        self.assertEqual(calls, [source.SOURCE_URL] * 3)
    def test_download_retries_server_errors_only(self):
        archive = self.root / source.ARCHIVE
        busy = urllib.error.HTTPError(source.SOURCE_URL, 503, "busy", {}, None)
        opener, calls = self.fake_opener([busy, b"bytes"])
        source.download(archive, opener=opener, sleep=lambda _: None)
        self.assertEqual(len(calls), 2)
        missing = urllib.error.HTTPError(source.SOURCE_URL, 404, "gone", {}, None)
        archive.unlink()
        opener, calls = self.fake_opener([missing, b"bytes"])
        with self.assertRaises(source.StageFailed) as caught:
            source.download(archive, opener=opener, sleep=lambda _: None)
        self.assertEqual((caught.exception.name, len(calls)), ("download", 1))
        self.assertFalse(archive.exists())
    def test_download_gives_up_after_last_attempt_and_leaves_no_partial_file(self):
        archive = self.root / source.ARCHIVE
        attempts = len(source.RETRY_DELAYS) + 1
        opener, calls = self.fake_opener([ConnectionResetError()] * attempts)
        with self.assertRaises(source.StageFailed) as caught:
            source.download(archive, opener=opener, sleep=lambda _: None)
        self.assertEqual(len(calls), attempts)
        self.assertIsInstance(caught.exception.cause, ConnectionResetError)
        self.assertFalse(archive.exists())
    def test_oversized_download_is_refused_without_retry(self):
        archive = self.root / source.ARCHIVE
        opener, calls = self.fake_opener([b"x" * (source.MAX_ARCHIVE + 1), b"bytes"])
        with self.assertRaises(source.StageFailed) as caught:
            source.download(archive, opener=opener, sleep=lambda _: None)
        self.assertIsInstance(caught.exception.cause, source.InvalidSource)
        self.assertEqual(len(calls), 1)
        self.assertFalse(archive.exists())
    def test_stage_names_the_failed_check(self):
        path = self.root / "bad.tar.gz"
        path.write_bytes(b"untrusted bytes")
        with self.assertRaises(source.StageFailed) as caught:
            source.stage("digest", source.verify_digest, path)
        self.assertEqual(caught.exception.name, "digest")

if __name__ == "__main__":
    unittest.main()
