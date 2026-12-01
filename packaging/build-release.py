#!/usr/bin/env python3
"""Build a redistributable Entware archive from verified upstream engine CI output."""
import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ASSET = "OpenMPTCProuterKeen-linux-arm64.tar.gz"
SCRIPTS = ("service.sh", "uninstall.sh", "policy.sh")
GO_TOOLS = ("omrkeen", "omrkeen-socks", "omrkeen-policy")

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def extract_engine(archive, target):
    with tarfile.open(archive, "r:gz") as src:
        for member in src:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or "\\" in member.name:
                raise ValueError(f"unexpected archive path: {name}")
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"unexpected archive entry: {name}")
            out = target.joinpath(*name.parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("xb") as file:
                shutil.copyfileobj(src.extractfile(member), file)
    hashed = (target / "SHA256SUMS").read_text().strip().split()
    if hashed != [digest(target / "mqvpn"), "mqvpn"]:
        raise ValueError("incorrect engine binary checksum")
    binary = (target / "mqvpn").read_bytes()
    if binary[:6] != b"\x7fELF\x02\x01" or int.from_bytes(binary[18:20], "little") != 183:
        raise ValueError("engine must be ELF64/AArch64")
    if not (target / "NOTICE").is_file() or not (target / "licenses").is_dir():
        raise ValueError("missing third-party license material")
    (target / "SHA256SUMS").unlink()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("dist"))
    args = parser.parse_args()
    if not re.fullmatch(r"v\d+\.\d+\.\d+", args.version):
        parser.error("use a vMAJOR.MINOR.PATCH tag")
    if f"\nversion={args.version}\n" not in (ROOT/"install.sh").read_text():
        parser.error("install.sh must pin the release tag")
    env = dict(os.environ, GOOS="linux", GOARCH="arm64", CGO_ENABLED="0", GOARM64="v8.0")
    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        extract_engine(args.engine, tmp)
        for cmd in GO_TOOLS:
            flags = "-s -w" + (" -X main.version=" + args.version[1:] if cmd == "omrkeen" else "")
            subprocess.run(["go","build","-buildvcs=false","-trimpath","-ldflags",flags,
                            "-o",str(tmp/cmd),"./cmd/"+cmd], cwd=ROOT, env=env, check=True)
        for name in SCRIPTS:
            data = (ROOT / "packaging" / name).read_bytes().replace(b"\r\n", b"\n")
            (tmp / name).write_bytes(data)
        for name in ("LICENSE", "THIRD_PARTY.md"):
            shutil.copyfile(ROOT/name, tmp/name)
        shutil.copyfile(ROOT/"cmd/omrkeen/web/fonts/OFL.txt",tmp/"licenses/Roboto-OFL.txt")
        with (args.out/ASSET).open("wb") as file:
            with gzip.GzipFile(filename="", fileobj=file, mode="wb",mtime=0) as zipped:
                with tarfile.open(fileobj=zipped,mode="w",format=tarfile.PAX_FORMAT) as out:
                    for path in sorted(tmp.rglob("*")):
                        if not path.is_file():
                            continue
                        entry = tarfile.TarInfo(path.relative_to(tmp).as_posix())
                        data = path.read_bytes()
                        entry.mode = 0o755 if entry.name in ("mqvpn", *GO_TOOLS, *SCRIPTS) else 0o644
                        entry.size = len(data)
                        out.addfile(entry,io.BytesIO(data))
    (args.out/"SHA256SUMS").write_bytes((digest(args.out/ASSET)+"  "+ASSET+"\n").encode())
    print((args.out/ASSET).resolve())

if __name__ == "__main__":
    main()
