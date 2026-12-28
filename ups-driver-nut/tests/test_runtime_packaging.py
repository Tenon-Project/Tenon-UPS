"""验证 package_guard 运行包重打包：保留原二进制、注入 ups-guard 并拒绝篡改输入。"""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile

import pytest


def test_guard_repack_preserves_binaries_and_rejects_tampered_input(tmp_path):
    """验证重打包后摘要更新、符号链接展开为实体文件、篡改归档被拒绝且 manifest 不变。"""
    script = Path(__file__).resolve().parents[1] / "tools" / "package_guard.py"
    spec = importlib.util.spec_from_file_location("nut_guard_packager", script)
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    archive = tmp_path / "nut-runtime-test.tar.gz"
    binary = b"verified-nut-binary"
    with tarfile.open(archive, "w:gz") as output:
        entry = tarfile.TarInfo("./bin/upsmon")
        entry.size = len(binary)
        entry.mode = 0o755
        output.addfile(entry, io.BytesIO(binary))
        link = tarfile.TarInfo("./bin/upsmon-alias")
        link.type = tarfile.SYMTYPE
        link.linkname = "upsmon"
        link.mode = 0o755
        output.addfile(link)
    manifest = {"nut_version": "2.8.5", "artifacts": {"test": {"filename": archive.name, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "size_bytes": archive.stat().st_size, "files": ["bin/upsmon", "bin/upsmon-alias"], "binaries": ["upsmon"]}}}
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    guard = script.parents[1] / "guard" / "ups_guard.py"
    package.package_guard(tmp_path, guard)
    result = json.loads(manifest_path.read_text())["artifacts"]["test"]
    assert result["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    with tarfile.open(archive, "r:gz") as bundle:
        assert bundle.extractfile("./bin/upsmon").read() == binary
        assert bundle.extractfile("./bin/ups-guard").read() == guard.read_bytes()
        assert bundle.getmember("./bin/ups-guard").mode == 0o755
        assert bundle.getmember("./bin/upsmon-alias").isfile()
        assert bundle.extractfile("./bin/upsmon-alias").read() == binary
    registration = json.loads((tmp_path / "nut-runtime-2.8.5-test.manifest.json").read_text())
    assert registration["archive_sha256"] == result["sha256"]
    assert registration["files"]["bin/upsmon"]["sha256"] == hashlib.sha256(binary).hexdigest()
    archive.write_bytes(b"tampered")
    before = manifest_path.read_bytes()
    with pytest.raises(ValueError, match="运行包校验失败"):
        package.package_guard(tmp_path, guard)
    assert manifest_path.read_bytes() == before
