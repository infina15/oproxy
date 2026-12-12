"""Проверка чтения одноразового TCP-хранилища настоящим конфигуратором."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from xml.dom import minidom
from uuid import uuid4

from test_tcp import ROOT, CHECKS


def platform_bin():
    name = "1cv8.exe" if os.name == "nt" else "1cv8"
    if os.environ.get("ONEC_BIN"):
        candidate = Path(os.environ["ONEC_BIN"]) / name
        if not candidate.is_file():
            raise FileNotFoundError(candidate)
        return candidate
    if shutil.which(name):
        return Path(shutil.which(name)).resolve()
    candidates = []
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            candidates.extend((Path(os.environ[env]) / "1cv8").glob("*/bin/" + name))
    candidates.extend(Path("/opt/1cv8").glob("*/*/" + name))
    return max(candidates, key=lambda p: tuple(map(int, re.findall(r"\d+", str(p.parent.parent.name if os.name == "nt" else p.parent.name)))), default=None)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Repository(unittest.TestCase):
    def test_dump_through_proxy(self):
        self.exercise(False)

    @unittest.skipUnless(os.environ.get("OPROXY_HEAVY_1C") == "1", "тяжёлый прогон выключен")
    def test_interrupted_commits_and_archive(self):
        self.exercise(True)

    def exercise(self, heavy):
        designer = platform_bin()
        if designer is None:
            self.skipTest("Конфигуратор 1С не установлен")
        server = designer.with_name("crserver" + designer.suffix)
        if not server.is_file():
            self.skipTest("Компонент сервера хранилища 1С не установлен")
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        storage = root / "storage"
        storage.mkdir()
        repo = uuid4().hex
        base = root / "base"
        user = uuid4().hex
        def run(*args):
            log = root / "designer.log"
            log.unlink(missing_ok=True)
            result = subprocess.run([designer, *args, "/DisableStartupDialogs", "/DisableStartupMessages",
                                     "/Out", log], cwd=root, timeout=180)
            self.assertEqual(result.returncode, 0, log.read_text(encoding="utf-8-sig", errors="replace") if log.exists() else str(args))

        def start(args, port, env=None):
            log = self.enterContext((root / f"{port}.log").open("wb"))
            proc = subprocess.Popen(args, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
            def stop():
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(15)
            self.addCleanup(stop)
            deadline = time.monotonic() + 20
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.5):
                        return
                except OSError:
                    time.sleep(.1)
            self.fail(f"Процесс {args[0]} не открыл порт, код {proc.poll()}")

        run("CREATEINFOBASE", f"File={base};")
        common = ["DESIGNER", "/F", base, "/ConfigurationRepositoryN", user, "/ConfigurationRepositoryF"]
        if not heavy:
            run(*common, storage / repo, "/ConfigurationRepositoryCreate", "-NoBind")
        port = free_port()
        start([server, "-port", str(port), "-d", storage], port)
        spool = root / "temp"
        spool.mkdir()
        proxy = free_port()
        start(["oscript", ROOT / "src/main.os", "start", "--proxy-port", str(proxy),
               "--storage-server", "127.0.0.1", "--storage-port", str(port), "--check-file", CHECKS], proxy,
              dict(os.environ, TEMP=str(spool), TMP=str(spool), TMPDIR=str(spool)))
        if heavy:
            remote = [*common, f"tcp://127.0.0.1:{proxy}/{repo}"]
            files = root / "files"
            files.mkdir()
            run("DESIGNER", "/F", base, "/DumpConfigToFiles", files)
            config = files / "Configuration.xml"
            doc = minidom.parse(str(config))
            children = doc.getElementsByTagName("ChildObjects")[0]
            template = doc.createElement("CommonTemplate")
            template.appendChild(doc.createTextNode("Payload"))
            children.appendChild(template)
            config.write_bytes(doc.toxml(encoding="UTF-8"))
            relative = Path("CommonTemplates/Payload/Ext/Template.bin")
            blob = files / relative
            blob.parent.mkdir(parents=True)
            version = doc.documentElement.getAttribute("version")
            (files / "CommonTemplates/Payload.xml").write_text(
                f'<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="{version}">'
                f'<CommonTemplate uuid="{uuid4()}"><Properties><Name>Payload</Name>'
                '<Synonym/><Comment/><TemplateType>BinaryData</TemplateType>'
                '</Properties></CommonTemplate></MetaDataObject>', encoding="utf-8")
            blob.write_bytes(b"initial")
            (files / "ConfigDumpInfo.xml").unlink(missing_ok=True)
            run("DESIGNER", "/F", base, "/LoadConfigFromFiles", files)
            run(*remote, "/ConfigurationRepositoryCreate")
            run(*remote, "/ConfigurationRepositoryLock")
            expected = hashlib.sha256()
            with blob.open("wb") as stream:
                for _ in range(96):
                    block = os.urandom(1024 * 1024)
                    stream.write(block)
                    expected.update(block)
            (files / "ConfigDumpInfo.xml").unlink(missing_ok=True)
            run(*remote, "/LoadConfigFromFiles", files, "-files",
                f"{Path('CommonTemplates/Payload.xml')},{relative}", "-Format", "Hierarchical", "-partial")
            run(*remote, "/UpdateDBCfg")
            for threshold in (68, 96):
                with subprocess.Popen([designer, *remote, "/ConfigurationRepositoryCommit",
                                       "-comment", "interrupted", "/DisableStartupDialogs",
                                       "/DisableStartupMessages"], cwd=root) as client:
                    try:
                        deadline = time.monotonic() + 180
                        while time.monotonic() < deadline and client.poll() is None:
                            if any(f.stat().st_size >= threshold * 1024**2
                                   for f in spool.glob("*.oproxy-request")):
                                break
                            time.sleep(.01)
                        else:
                            self.fail(f"Помещение не достигло {threshold} МиБ")
                    finally:
                        if client.poll() is None:
                            client.kill()
                        client.wait(15)
                deadline = time.monotonic() + 20
                while list(spool.glob("*.oproxy-request")) and time.monotonic() < deadline:
                    time.sleep(.1)
                self.assertFalse(list(spool.glob("*.oproxy-request")))
            run(*remote, "/ConfigurationRepositoryCommit", "-comment", "roundtrip")
            run(*remote, "/ConfigurationRepositoryClearLocalCache")
            archive = root / "received.cf"
            run(*remote, "/ConfigurationRepositoryDumpCfg", archive, "-v", "-1")
            verify = root / "verify"
            run("CREATEINFOBASE", f"File={verify};")
            run("DESIGNER", "/F", verify, "/LoadCfg", archive)
            export = root / "received"
            export.mkdir()
            run("DESIGNER", "/F", verify, "/DumpConfigToFiles", export)
            with (export / relative).open("rb") as stream:
                self.assertEqual(hashlib.file_digest(stream, "sha256").digest(), expected.digest())
            return
        # CF containers include timestamps. Compare metadata exported by Designer.
        snapshots = []
        for endpoint in (port, proxy):
            archive = root / f"{endpoint}.cf"
            run(*common, f"tcp://127.0.0.1:{endpoint}/{repo}", "/ConfigurationRepositoryDumpCfg", archive, "-v", "-1")
            local = ["DESIGNER", "/F", base]
            run(*local, "/LoadCfg", archive)
            export = root / str(endpoint)
            export.mkdir()
            run(*local, "/DumpConfigToFiles", export)
            snapshots.append({f.relative_to(export): f.read_bytes() for f in export.rglob("*")
                              if f.is_file() and f.name != "ConfigDumpInfo.xml"})
        self.assertIn(Path("Configuration.xml"), snapshots[0])
        self.assertEqual(*snapshots)


if __name__ == "__main__":
    unittest.main()
