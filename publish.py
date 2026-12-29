"""Checks, signs and publishes a CryBox version. Used by .github/workflows/publish.yml.

  publish.py show <catalog.txt>   says what is about to be approved
  publish.py sign <candidate>     checks it again, signs it, publishes it

The catalog is a signed list: a version, its name, and the SHA-256 of each 4 MiB block. Consoles
refuse anything the system key has not signed, and any catalog older than the last one they saw.
"""
import base64
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

MAGIC = b"CRYCAT1\n"
BLOCK = 4 << 20
MAX_KERNEL, MAX_SYSTEM = 40 << 20, 2 << 30
REPO = os.environ.get("GITHUB_REPOSITORY", "")


def read(text):
    """The exact shape the build writes, and nothing else."""
    lines = text.decode("utf-8").split("\n")
    if lines.pop() != "" or len(text) > 1 << 19:
        sys.exit("unexpected catalog")
    catalog = re.fullmatch(r"numero=([0-9]{1,12})", lines[0])
    system = re.fullmatch(r"systeme=([0-9]{1,8})\t([0-9]{1,10})\t([0-9]{1,10})\t(crybox-[0-9]{1,8}\.img)\t([^\t]{1,30})\t([^\t]{0,160})", lines[1])
    if not catalog or not system or not (system[5] + system[6]).isprintable():
        sys.exit("unexpected catalog")
    number, root, kernel = int(system[1]), int(system[2]), int(system[3])
    blocks = [re.fullmatch(r"bloc=([0-9a-f]{64})", line) for line in lines[2:]]
    size = root + kernel
    right = int(catalog[1]) // 1000 == number and system[4] == f"crybox-{number}.img" and 0 < kernel <= MAX_KERNEL and 0 < root and size <= MAX_SYSTEM
    if not right or not all(blocks) or len(blocks) != -(-size // BLOCK):
        sys.exit("unexpected catalog")
    return int(catalog[1]), number, size, system[5], system[6], [b[1] for b in blocks]


def show(path):
    text = Path(path).read_bytes()
    _, number, size, name, notes, _ = read(text)
    sha = hashlib.sha256(text).hexdigest()
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"request={sha}\ntitle={name} ({number})\n")
    plain = re.sub(r"([\\`*_{}\[\]()<>#|!@&])", r"\\\1", f"{name}\n\n{notes}")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
        out.write(f"## {plain}\n\nNumber {number}, {size / 1e6:.0f} MB. Request `{sha}`\n")


def last_published():
    """Number of the catalog online now, 0 if nothing has ever been published."""
    tags = subprocess.run(["gh", "api", f"repos/{REPO}/releases", "--paginate", "--jq", ".[].tag_name"], check=True, capture_output=True, text=True).stdout.split()
    return max([int(m[1]) for m in (re.fullmatch(r"v([0-9]+)", t) for t in tags) if m], default=0)


def signed(text):
    # Raw Ed25519 seed, wrapped as openssl expects it
    seed = base64.b64decode(os.environ.pop("SYSTEM_KEY"), validate=True)
    if len(seed) != 32:
        sys.exit("the system key is not usable")
    head = MAGIC + struct.pack("<I", len(text)) + text
    public = bytes.fromhex(Path(__file__).with_name("system-key.pub").read_text().strip())
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        d = Path(d)
        (d / "key").write_bytes(bytes.fromhex("302e020100300506032b657004220420") + seed)
        (d / "pub").write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
        (d / "head").write_bytes(head)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", d / "key", "-in", d / "head", "-out", d / "sig"], check=True)
        # A wrong key would publish a catalog that every console refuses
        subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", d / "pub", "-in", d / "head", "-sigfile", d / "sig"], check=True)
        return head + (d / "sig").read_bytes()


def sign(folder):
    folder = Path(folder)
    text = (folder / "catalog.txt").read_bytes()
    if hashlib.sha256(text).hexdigest() != os.environ["REQUEST"]:
        sys.exit("the candidate is not the version that was approved")
    _, number, size, name, notes, blocks = read(text)
    if number <= last_published():
        sys.exit(f"number {number} has already been published")
    image = Path(f"crybox-{number}.img")
    done, left = 0, b""
    with open(image, "wb") as out:
        for piece in sorted(folder.glob("piece.[0-9][0-9][0-9]")):
            left += piece.read_bytes()
            while len(left) >= BLOCK or (left and done * BLOCK + len(left) == size):
                block, left = left[:BLOCK], left[BLOCK:]
                if done >= len(blocks) or hashlib.sha256(block).hexdigest() != blocks[done]:
                    sys.exit(f"block {done} is not the one that was approved")
                out.write(block)
                done += 1
    if left or done != len(blocks) or image.stat().st_size != size:
        sys.exit("the version is not complete")
    Path("catalogue").write_bytes(signed(text))
    if os.environ.get("DRY_RUN"):
        return
    subprocess.run(["gh", "release", "create", f"v{number}", image, "catalogue", "-R", REPO, "--latest", "--title", name, "--notes", notes or name], check=True)


{"show": show, "sign": sign}[sys.argv[1]](sys.argv[2])
