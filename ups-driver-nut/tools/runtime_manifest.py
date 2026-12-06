from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile


def write_runtime_manifests(dist: Path) -> None:
    distribution = json.loads((dist / "manifest.json").read_text())
    for arch, artifact in distribution["artifacts"].items():
        archive = dist / artifact["filename"]
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != artifact["sha256"]:
            raise ValueError("运行包摘要不匹配")
        files = {}
        executables = []
        with tarfile.open(archive) as source:
            for member in source:
                if member.isdir():
                    continue
                path = member.name.removeprefix("./")
                if not member.isfile() or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts or path in files:
                    raise ValueError("运行包成员非法")
                content = source.extractfile(member).read()
                executable = bool(member.mode & 0o111) and path.startswith(("bin/", "libexec/"))
                files[path] = {"sha256": hashlib.sha256(content).hexdigest(), "size": len(content), "executable": executable}
                if executable:
                    executables.append(path)
        manifest = {"schema_version": 1, "name": "nut-runtime", "version": distribution["nut_version"], "arch": arch, "archive_sha256": digest, "files": files, "executables": sorted(executables)}
        target = dist / f"nut-runtime-{distribution['nut_version']}-{arch}.manifest.json"
        temporary = target.with_suffix(".tmp")
        temporary.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        temporary.replace(target)
