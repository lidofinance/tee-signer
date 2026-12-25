#!/usr/bin/env python3
"""Regression checks for distribution notices; no network or native build."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
import warnings
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("bundle_licenses", Path(__file__).with_name("bundle-licenses.py"))
licenses = importlib.util.module_from_spec(spec)
spec.loader.exec_module(licenses)


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binary = self.root / "runner"
        self.binary.write_bytes(b"binary fixture")
        self.goroot = self.root / "go"
        (self.goroot / "src/vendor/example").mkdir(parents=True)
        (self.goroot / "LICENSE").write_text("Go BSD licence")
        (self.goroot / "src/vendor/example/LICENSE").write_text("vendored standard library notice")
        self.module = self.root / "module"
        self.module.mkdir()
        (self.module / "LICENSE").write_text("dependency licence")
        (self.module / "NOTICE").write_text("upstream attribution")
        self.info = {"GoVersion": "go1.26.0", "Settings": [], "Deps": [
            {"Path": "example.org/lib", "Version": "v1.0.0"},
        ]}
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        mock = patch.object(licenses, "run", side_effect=self.run_command)
        mock.start()
        self.addCleanup(mock.stop)

    def run_command(self, *args):
        if args[1:3] == ("version", "-m"):
            return json.dumps(self.info)
        if args[1:] == ("env", "GOVERSION"):
            return "go1.26.0\n"
        if args[1:] == ("env", "GOROOT"):
            return str(self.goroot)
        if args[1:4] == ("mod", "download", "-json"):
            return json.dumps({"Dir": str(self.module)})
        raise AssertionError(args)

    def test_bundle_preserves_upstream_notice_and_is_repeatable(self):
        licenses.bundle(self.binary, {})
        out = Path(str(self.binary) + ".licenses")
        before = {p.name: p.read_bytes() for p in out.iterdir()}
        text = before["THIRD_PARTY_NOTICES"].decode()
        for required in ("upstream attribution", "dependency licence", "vendored standard library notice",
                         "example.org/lib@v1.0.0", "Go BSD licence"):
            self.assertIn(required, text)
        self.assertNotIn(str(self.root), text)
        self.assertEqual(before["LICENSE"], (licenses.ROOT / "LICENSE").read_bytes())
        licenses.bundle(self.binary, {})
        self.assertEqual(before, {p.name: p.read_bytes() for p in out.iterdir()})
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o644 for p in out.iterdir()))

    def test_missing_dependency_notices_fail_before_writing_bundle(self):
        for p in self.module.iterdir():
            p.unlink()
        with self.assertRaisesRegex(ValueError, "no licence or notice"):
            licenses.bundle(self.binary, {})
        self.assertFalse(Path(str(self.binary) + ".licenses").exists())

    def hashtree_module(self, commit):
        """Makes the fixture module hashtree-bindings with a library built from commit."""
        self.info["Deps"][0]["Path"] = licenses.HASHTREE_BINDINGS
        version = self.module / "lib/HASHTREE_VERSION"
        version.parent.mkdir(exist_ok=True)
        if commit is None:
            version.unlink(missing_ok=True)
        else:
            version.write_text(commit + "\n")

    def test_native_archive_at_the_pinned_commit_gets_the_pinned_notices(self):
        pinned = (licenses.HASHTREE_NOTICES / "HASHTREE_VERSION").read_text().strip()
        self.assertRegex(pinned, "^[0-9a-f]{40}$")
        self.hashtree_module(pinned)
        licenses.bundle(self.binary, {})
        text = (Path(str(self.binary) + ".licenses") / "THIRD_PARTY_NOTICES").read_text()
        label = f"hashtree (native libhashtree.a, OffchainLabs/hashtree@{pinned[:12]}) / "
        for name, required in (("LICENSE", "Prysmatic Labs"), ("LICENSE.intel-ipsec-mb", "Intel Corporation"),
                               ("NOTICE.source-headers", "Offchain Labs")):
            self.assertIn(label + name + "\n", text)
            self.assertIn(required, (licenses.HASHTREE_NOTICES / name).read_text())
        self.assertIn("dependency licence", text)

    def test_missing_pinned_hashtree_notice_is_rejected(self):
        pinned = (licenses.HASHTREE_NOTICES / "HASHTREE_VERSION").read_text().strip()
        self.hashtree_module(pinned)
        for name in licenses.HASHTREE_NOTICE_FILES:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                copy = Path(tmp)
                for path in licenses.HASHTREE_NOTICES.iterdir():
                    if path.name != name:
                        (copy / path.name).write_bytes(path.read_bytes())
                with patch.object(licenses, "HASHTREE_NOTICES", copy):
                    with self.assertRaisesRegex(ValueError, name):
                        licenses.bundle(self.binary, {})
                self.assertFalse(Path(str(self.binary) + ".licenses").exists())

    def test_changed_pinned_hashtree_notice_is_rejected(self):
        pinned = (licenses.HASHTREE_NOTICES / "HASHTREE_VERSION").read_text().strip()
        self.hashtree_module(pinned)
        changes = {"emptied": lambda data: b"", "one more space": lambda data: data + b" "}
        for name in licenses.HASHTREE_NOTICE_FILES:
            for what, change in changes.items():
                with self.subTest(name=name, change=what), tempfile.TemporaryDirectory() as tmp:
                    copy = Path(tmp)
                    for path in licenses.HASHTREE_NOTICES.iterdir():
                        data = path.read_bytes()
                        (copy / path.name).write_bytes(change(data) if path.name == name else data)
                    with patch.object(licenses, "HASHTREE_NOTICES", copy):
                        with self.assertRaisesRegex(ValueError, f"pinned notice {name} differs from its sha256"):
                            licenses.bundle(self.binary, {})
                    self.assertFalse(Path(str(self.binary) + ".licenses").exists())

    def test_notice_file_without_a_pinned_sha256_is_rejected(self):
        pinned = (licenses.HASHTREE_NOTICES / "HASHTREE_VERSION").read_text().strip()
        self.hashtree_module(pinned)
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp)
            for path in licenses.HASHTREE_NOTICES.iterdir():
                (copy / path.name).write_bytes(path.read_bytes())
            (copy / "NOTICE.added").write_text("a notice nobody pinned")
            with patch.object(licenses, "HASHTREE_NOTICES", copy):
                with self.assertRaisesRegex(ValueError, "NOTICE.added has no pinned sha256"):
                    licenses.bundle(self.binary, {})
        self.assertFalse(Path(str(self.binary) + ".licenses").exists())

    def test_hashtree_bindings_replaced_by_a_fork_gets_the_same_check(self):
        pinned = (licenses.HASHTREE_NOTICES / "HASHTREE_VERSION").read_text().strip()
        self.hashtree_module(None)
        self.info["Deps"][0]["Replace"] = {"Path": "example.org/fork/hashtree-bindings", "Version": "v0.2.7"}
        with self.assertRaisesRegex(ValueError, "review the notices of the new commit"):
            licenses.bundle(self.binary, {})
        self.assertFalse(Path(str(self.binary) + ".licenses").exists())
        self.hashtree_module(pinned)
        licenses.bundle(self.binary, {})
        text = (Path(str(self.binary) + ".licenses") / "THIRD_PARTY_NOTICES").read_text()
        self.assertIn(f"OffchainLabs/hashtree@{pinned[:12]}) / LICENSE.intel-ipsec-mb\n", text)
        self.assertIn("example.org/fork/hashtree-bindings@v0.2.7 / LICENSE\n", text)

    def test_native_archive_at_another_commit_is_rejected(self):
        pinned = (licenses.HASHTREE_NOTICES / "HASHTREE_VERSION").read_text().strip()
        # A short or empty name is no match: the compare is exact.
        for commit in ("0" * 40, None, pinned[:12], pinned + "0", ""):
            with self.subTest(commit=commit):
                self.hashtree_module(commit)
                with self.assertRaisesRegex(ValueError, "review the notices of the new commit"):
                    licenses.bundle(self.binary, {})
                self.assertFalse(Path(str(self.binary) + ".licenses").exists())

    def test_external_local_replacement_is_rejected(self):
        self.info["Deps"][0]["Replace"] = {"Path": "../external"}
        with self.assertRaisesRegex(ValueError, "external local replacements"):
            licenses.bundle(self.binary, {})

    def test_blst_replaced_by_the_repo_copy_gets_its_notices_once(self):
        self.info["Main"] = {"Path": licenses.FIRST_PARTY + "gateway"}
        self.info["Deps"] = [
            {"Path": licenses.FIRST_PARTY + "signer-core", "Version": "v0.0.0"},
            {"Path": "github.com/supranational/blst", "Version": "v0.3.17",
             "Replace": {"Path": "../signer-core/third_party/blst", "Version": "(devel)"}},
        ]
        licenses.bundle(self.binary, {})
        text = (Path(str(self.binary) + ".licenses") / "THIRD_PARTY_NOTICES").read_text()
        self.assertEqual(text.count("blst (signer-core/third_party/blst) / LICENSE"), 1)
        # Any other folder under that module path is still a local replacement.
        self.info["Deps"][1]["Replace"]["Path"] = "../signer-core/third_party"
        with self.assertRaisesRegex(ValueError, "external local replacements"):
            licenses.bundle(self.binary, {})

    def blst_replacement(self, main, path="github.com/supranational/blst"):
        """Makes the fixture a binary of main whose only dependency is path,
        replaced by the repo's blst folder. No signer-core dependency."""
        self.info["Main"] = {"Path": main}
        self.info["Deps"] = [{"Path": path, "Version": "v0.3.17",
                              "Replace": {"Path": "../signer-core/third_party/blst", "Version": "(devel)"}}]

    def test_blst_replacement_without_signer_core_gets_its_notices(self):
        self.blst_replacement(licenses.FIRST_PARTY + "gateway")
        licenses.bundle(self.binary, {})
        text = (Path(str(self.binary) + ".licenses") / "THIRD_PARTY_NOTICES").read_text()
        self.assertEqual(text.count("blst (signer-core/third_party/blst) / LICENSE"), 1)

    def test_repo_blst_folder_is_refused_for_another_module_or_main(self):
        # The second main path has the length of a first-party one, so only
        # the check of its prefix refuses it.
        other_main = "github.com/lidofinance/tee-signor/gateway"
        self.assertEqual(len(other_main), len(licenses.FIRST_PARTY + "gateway"))
        for what, main, path in (
                ("another module", licenses.FIRST_PARTY + "gateway", "example.org/other"),
                ("a main module outside the repo", other_main, "github.com/supranational/blst")):
            with self.subTest(what=what):
                self.blst_replacement(main, path)
                with self.assertRaisesRegex(ValueError, "external local replacements"):
                    licenses.bundle(self.binary, {})
                self.assertFalse(Path(str(self.binary) + ".licenses").exists())


LOCK = """# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "demo"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{sum}"

[[package]]
name = "local"
version = "0.1.0"
dependencies = [
 "demo",
]
"""


@contextlib.contextmanager
def without_data_filter():
    """tarfile as on Python before 3.12, which has no extraction filters."""
    saved = getattr(tarfile, "data_filter", None)
    if saved is not None:
        del tarfile.data_filter
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            yield
    finally:
        if saved is not None:
            tarfile.data_filter = saved


class CrateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "cargo-home"
        self.cache = self.home / "registry/cache/index.crates.io-0000000000000000"
        self.cache.mkdir(parents=True)
        self.archive = self.cache / "demo-1.2.3.crate"
        self.archive.write_bytes(self.crate(b"demo crate licence"))
        self.lock = self.root / "Cargo.lock"
        self.lock.write_text(LOCK.format(sum=hashlib.sha256(self.archive.read_bytes()).hexdigest()))

    @staticmethod
    def crate(licence, extra=None):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for name, body in (("demo-1.2.3/LICENSE-MIT", licence), ("demo-1.2.3/src/lib.rs", b"")):
                info = tarfile.TarInfo(name)
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
            if extra is not None:
                tar.addfile(extra, io.BytesIO(b"x" * extra.size))
        return out.getvalue()

    def use(self, data):
        """Puts data in the cache as the demo archive, with its sha256 in the lock."""
        self.archive.write_bytes(data)
        self.lock.write_text(LOCK.format(sum=hashlib.sha256(data).hexdigest()))

    def test_lock_parser_without_tomllib(self):
        parsed = licenses.lock_crates(self.lock.read_text())
        with patch.dict("sys.modules", {"tomllib": None}):
            self.assertEqual(licenses.lock_crates(self.lock.read_text()), parsed)
        self.assertEqual([p[:2] for p in parsed], [("demo", "1.2.3")])

    def test_notices_come_from_the_checked_archive(self):
        sections = []
        licenses.add_crate_notices(sections, self.lock, self.home)
        self.assertEqual(sections, [("Rust crate demo-1.2.3 / LICENSE-MIT", "demo crate licence")])

    def test_changed_archive_is_rejected(self):
        self.archive.write_bytes(self.crate(b"another licence"))
        with self.assertRaisesRegex(ValueError, "differs from its sha256"):
            licenses.add_crate_notices([], self.lock, self.home)

    def test_changed_archive_in_a_second_index_folder_is_rejected(self):
        other = self.home / "registry/cache/index.crates.io-1111111111111111"
        other.mkdir()
        (other / "demo-1.2.3.crate").write_bytes(self.crate(b"another licence"))
        with self.assertRaisesRegex(ValueError, "differs from its sha256"):
            licenses.add_crate_notices([], self.lock, self.home)

    def test_notices_without_extraction_filter(self):
        # Python before 3.12 has no tarfile.data_filter.
        with without_data_filter():
            sections = []
            licenses.add_crate_notices(sections, self.lock, self.home)
        self.assertEqual(sections, [("Rust crate demo-1.2.3 / LICENSE-MIT", "demo crate licence")])

    def test_unsafe_members_are_rejected(self):
        def member(name, kind=tarfile.REGTYPE, link="", size=1):
            info = tarfile.TarInfo(name)
            info.type, info.linkname, info.size = kind, link, size
            return info
        cases = {
            "absolute name": member("/tmp/demo-escape"),
            "parent folder": member("demo-1.2.3/../demo-escape"),
            "symlink": member("demo-1.2.3/src/link.rs", tarfile.SYMTYPE, "/etc/passwd", 0),
            "hardlink": member("demo-1.2.3/src/hard.rs", tarfile.LNKTYPE, "demo-1.2.3/LICENSE-MIT", 0),
            "device": member("demo-1.2.3/dev", tarfile.CHRTYPE, size=0),
        }
        for what, info in cases.items():
            for filtered in (True, False):
                with self.subTest(what=what, filter=filtered):
                    self.use(self.crate(b"demo crate licence", info))
                    with contextlib.ExitStack() as stack:
                        if not filtered:
                            stack.enter_context(without_data_filter())
                        with self.assertRaisesRegex(ValueError, "a link, a special file or a path outside"):
                            licenses.add_crate_notices([], self.lock, self.home)

    def test_missing_archive_is_rejected(self):
        self.archive.unlink()
        with self.assertRaisesRegex(ValueError, "no archive"):
            licenses.add_crate_notices([], self.lock, self.home)


if __name__ == "__main__":
    unittest.main()
