"""将 ups_guard.py 注入各架构 NUT 运行包并重算摘要、刷新文件级清单。"""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import runpy
from pathlib import Path
import tarfile
import tempfile


def package_guard(dist: Path, guard: Path) -> None:
    """把守卫脚本编译校验后替换进每个架构归档的 bin/ups-guard，原子回写 dist。"""
    script = guard.read_bytes()
    compile(script, str(guard), "exec")
    manifest_path = dist / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    staged = []
    with tempfile.TemporaryDirectory(dir=dist) as directory:
        for arch, artifact in manifest["artifacts"].items():
            archive = dist / artifact["filename"]
            if archive.parent != dist or hashlib.sha256(archive.read_bytes()).hexdigest() != artifact["sha256"]:
                raise ValueError(f"运行包校验失败: {arch}")
            target = Path(directory) / archive.name
            with tarfile.open(archive, "r:gz") as source, tarfile.open(target, "w:gz") as output:
                names = set()
                for member in source.getmembers():
                    name = member.name.removeprefix("./")
                    if name == "bin/ups-guard":
                        continue
                    names.add(name)
                    if member.issym() or member.islnk():
                        payload = source.extractfile(member).read()
                        member = copy.copy(member)
                        member.type = tarfile.REGTYPE
                        member.linkname = ""
                        member.size = len(payload)
                        output.addfile(member, io.BytesIO(payload))
                    else:
                        output.addfile(member, source.extractfile(member) if member.isfile() else None)
                entry = tarfile.TarInfo("./bin/ups-guard")
                entry.mode = 0o755
                entry.size = len(script)
                output.addfile(entry, io.BytesIO(script))
                names.add("bin/ups-guard")
            with tarfile.open(target, "r:gz") as check:
                assert check.extractfile("./bin/ups-guard").read() == script
            artifact["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
            artifact["size_bytes"] = target.stat().st_size
            artifact["files"] = sorted(set(artifact["files"]) | {"bin/ups-guard"})
            artifact["binaries"] = sorted(set(artifact["binaries"]) | {"ups-guard"})
            staged.append((target, archive))
        for target, archive in staged:
            target.replace(archive)
        temporary_manifest = Path(directory) / "manifest.json"
        temporary_manifest.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        temporary_manifest.replace(manifest_path)
    runpy.run_path(str(Path(__file__).with_name("runtime_manifest.py")))["write_runtime_manifests"](dist)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", type=Path, default=Path(__file__).resolve().parents[1] / "dist")
    args = parser.parse_args()
    package_guard(args.dist.resolve(), Path(__file__).resolve().parents[1] / "guard" / "ups_guard.py")
