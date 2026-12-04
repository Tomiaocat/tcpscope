"""Copy the allowlisted source snapshot into an existing Space checkout."""
import re
import shutil
import subprocess
import sys
from pathlib import Path

source, space = map(Path.resolve, map(Path, sys.argv[1:3]))
meta = source / "deploy/huggingface"
manifest = space / "tcpscope-managed-files.txt"
fixed = {"go.mod", "go.sum", "awesome_tcp.html", "LICENSE", "README.md",
         "ARTWORK-NOTICE.txt", "Dockerfile", "hf-start.sh"}
safe_go = re.compile(r"^[A-Za-z0-9_]+\.go$")
tracked = subprocess.check_output(["git", "-C", str(source), "ls-files", "-z"]).decode().split("\0")
copies = {name: source / name for name in tracked if safe_go.fullmatch(name)}
copies.update({name: source / name for name in ("go.mod", "awesome_tcp.html", "LICENSE", "ARTWORK-NOTICE.txt")})
if "go.sum" in tracked:
    copies["go.sum"] = source / "go.sum"
copies.update({name: meta / name for name in ("Dockerfile", "hf-start.sh")})
for name, src in copies.items():
    if not src.is_file() or src.is_symlink():
        raise SystemExit(f"Invalid deployment source: {name}")
if manifest.is_symlink() or (space / "README.md").is_symlink():
    raise SystemExit("Unexpected symlink in deployed Space")
incoming = set(copies) | {"README.md"}
old = set(manifest.read_text().splitlines()) if manifest.is_file() else set()
if not all(name in fixed or safe_go.fullmatch(name) for name in old):
    raise SystemExit("Invalid managed files manifest")
for name in old - incoming:
    (space / name).unlink(missing_ok=True)
for name, src in sorted(copies.items()):
    dest = space / name
    if dest.is_symlink():
        raise SystemExit(f"Unexpected target symlink: {name}")
    shutil.copyfile(src, dest)
(space / "README.md").write_text((meta / "space-header.md").read_text() + "\n" + (source / "README.md").read_text())
manifest.write_text("\n".join(sorted(incoming)) + "\n")
