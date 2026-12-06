from __future__ import annotations

import base64
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import zipfile


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import embedded_tailscale as embedding


class TailscaleSourceTests(unittest.TestCase):
    def test_upstream_scan_uses_the_official_module_and_the_same_locked_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            source = parent / "source"
            source.mkdir()
            baseline = "module example.invalid/engine\n\ngo 1.27.4\n\nrequire tailscale.com v1.106.4\n"
            (source / "go.mod").write_text(f"{baseline}\n{embedding.REPLACEMENT}\n")
            (source / "go.sum").write_bytes(b"locked\n")
            output = parent / "audit"
            embedding.upstream_view(source, output)
            self.assertEqual((output / "go.mod").read_text().strip(), baseline.strip())
            self.assertEqual((output / "go.sum").read_bytes(), b"locked\n")
            (source / "go.mod").write_text(baseline)
            with self.assertRaisesRegex(ValueError, "locked Tailscale replacement"):
                embedding.upstream_view(source, parent / "unexpected")
            self.assertFalse((parent / "unexpected").exists())

    def test_module_identity_covers_the_license_names_and_final_source_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            source = parent / "source"
            source.mkdir()
            files = {"go.mod": f"module {embedding.MODULE}\n".encode(), "LICENSE": b"license\n", "src/main.go": b"package src\n"}
            for name, data in files.items():
                target = source / name
                target.parent.mkdir(exist_ok=True)
                target.write_bytes(data)
            prefix = f"{embedding.MODULE}@{embedding.REVISION}/"
            lines = [f"{hashlib.sha256(data).hexdigest()}  {prefix}{name}\n" for name, data in sorted(files.items())]
            expected = "h1:" + base64.b64encode(hashlib.sha256("".join(lines).encode()).digest()).decode()
            first, second = parent / "first", parent / "second"
            embedding.write_module(source, first, expected)
            embedding.write_module(source, second, expected)
            archive = f"{embedding.REVISION}.zip"
            self.assertEqual((first / archive).read_bytes(), (second / archive).read_bytes())
            with zipfile.ZipFile(first / archive) as module:
                self.assertEqual(module.namelist(), [prefix + name for name in sorted(files)])
                self.assertEqual(module.read(prefix + "LICENSE"), files["LICENSE"])
            (source / "src/main.go").write_bytes(b"package changed\n")
            with self.assertRaisesRegex(ValueError, "differs from go.sum"):
                embedding.write_module(source, parent / "changed", expected)
            (source / "go.mod").write_text("module tailscale.com\n")
            with self.assertRaisesRegex(ValueError, "distribution module identity"):
                embedding.write_module(source, parent / "wrong-module", expected)

    def test_linkage_requires_the_pinned_client_and_its_wireguard_backend(self):
        client_sum, wireguard_sum = "h1:client", "h1:wireguard"
        engine = "github.com/tailscale/wireguard-go"
        rows = (f"tailscale.com/tsnet {embedding.UPSTREAM} {embedding.VERSION} "
                f"{embedding.MODULE} {embedding.REVISION} {client_sum}\n"
                f"{engine}/device {engine} {embedding.WIREGUARD_VERSION} {wireguard_sum}\n")
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "go.sum").write_text(
                f"{embedding.MODULE} {embedding.REVISION} {client_sum}\n{engine} {embedding.WIREGUARD_VERSION} {wireguard_sum}\n")
            with patch.object(embedding.subprocess, "run", return_value=SimpleNamespace(stdout=rows)):
                verified = embedding.verify_linked(Path("go"), source, "with_tailscale", ("./experimental/libbox",), {})
            self.assertEqual(verified["source"], f"{embedding.MODULE}@{embedding.REVISION}")
            for bad in (rows.splitlines()[0], rows.replace(embedding.VERSION + " ", "v1.102.1 "),
                        rows.replace(wireguard_sum, "h1:other")):
                with self.subTest(bad=bad), patch.object(embedding.subprocess, "run", return_value=SimpleNamespace(stdout=bad)):
                    with self.assertRaisesRegex(ValueError, "Tailscale"):
                        embedding.verify_linked(Path("go"), source, "with_tailscale", ("./experimental/libbox",), {})
