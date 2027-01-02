"""Checks, signs and publishes a CryBox version. Used by .github/workflows/publish.yml.

  publish.py show <catalog.txt>   says what is about to be approved
  publish.py sign <candidate> <big game>
                                  checks it again, signs it, publishes it; <big game> is the folder
                                  that holds a big game not published yet, if there is one

The catalog is a signed list: a version, its name, and the SHA-256 of each 4 MiB block, then the
games of the store and their pictures, each with its size and SHA-256. Consoles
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
MAX_GAME, MAX_PICTURE, MAX_GAMES, MAX_BIG = 41 << 20, 1 << 20, 100, 1900 << 20
GAME = re.compile(r"jeu=([a-z0-9][a-z0-9-]{0,39})\t([0-9]{1,9})\t([0-9a-f]{64})\t([01])\t(jeu-[a-z0-9-]{1,60}\.crybox)\t([^\t]{1,12})\t([^\t]{1,40})\t([^\t]{0,80})")
# A big game is published once, in a release of its own, and stays there for every later version
BIG = re.compile(r"grandjeu=([a-z0-9][a-z0-9-]{0,39})\t([0-9]{1,10})\t([0-9a-f]{64})\t([01])\t((jeu-[a-z0-9.-]{1,60})/(jeu-[a-z0-9.-]{1,80}\.crybox))\t([^\t]{1,12})\t([^\t]{1,40})\t([^\t]{0,80})")
PICTURE = re.compile(r"jaquette=([a-z0-9][a-z0-9-]{0,39})\t([0-9]{1,9})\t([0-9a-f]{64})\t(jaquette-[a-z0-9-]{1,60}\.cbi)")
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
    size = root + kernel
    end = 2 + -(-size // BLOCK)
    blocks = [re.fullmatch(r"bloc=([0-9a-f]{64})", line) for line in lines[2:end]]
    right = int(catalog[1]) // 1000 == number and system[4] == f"crybox-{number}.img" and 0 < kernel <= MAX_KERNEL and 0 < root and size <= MAX_SYSTEM
    if not right or not all(blocks) or len(blocks) != -(-size // BLOCK):
        sys.exit("unexpected catalog")
    return int(catalog[1]), number, size, system[5], system[6], [b[1] for b in blocks], read_games(lines[end:])


def read_games(lines):
    """Pairs of lines: a game, then its picture. Returns {file: (size, sha)}, what to show, and the big games."""
    files, shown, seen, bigs = {}, [], set(), {}
    if len(lines) % 2 or len(lines) > 2 * MAX_GAMES:
        sys.exit("unexpected games")
    for line, picture in zip(lines[::2], map(PICTURE.fullmatch, lines[1::2])):
        game = GAME.fullmatch(line)
        if big := BIG.fullmatch(line):
            version, name, about = big[8], big[9], big[10]
            if not picture or big[1] != picture[1] or big[1] in seen or big[6] in bigs or ".." in big[6] or not (name + version + about).isprintable():
                sys.exit("unexpected games")
            if not 0 < int(big[2]) <= MAX_BIG or not 0 < int(picture[2]) <= MAX_PICTURE:
                sys.exit("unexpected games")
            seen.add(big[1])
            files[picture[4]] = int(picture[2]), picture[3]
            bigs[big[6]] = big[7], int(big[2]), big[3], f"{big[9]} {big[8]}"
            shown.append(f"{big[9]} {big[8]}, {int(big[2]) / 1e6:.0f} MB, a program" + (", may use the Internet" if big[4] == "1" else ""))
            continue
        if not game or not picture or game[1] != picture[1] or game[1] in seen or game[1] == "systeme" or not (game[6] + game[7] + game[8]).isprintable():
            sys.exit("unexpected games")
        if not 0 < int(game[2]) <= MAX_GAME or not 0 < int(picture[2]) <= MAX_PICTURE:
            sys.exit("unexpected games")
        seen.add(game[1])
        files[game[5]], files[picture[4]] = (int(game[2]), game[3]), (int(picture[2]), picture[3])
        shown.append(f"{game[7]} {game[6]}, {int(game[2]) / 1e6:.1f} MB" + (", may use the Internet" if game[4] == "1" else ""))
    if len(files) + len(bigs) != len(lines):
        sys.exit("unexpected games")
    return files, shown, bigs


def online(tag, file, size, sha):
    """True if this big game is already published, unchanged. Refuses another file under the same name."""
    asked = subprocess.run(["gh", "api", f"repos/{REPO}/releases/tags/{tag}", "--jq", '.assets[] | "\\(.name) \\(.size) \\(.digest)"'], capture_output=True, text=True)
    if asked.returncode:
        if "404" not in asked.stderr:
            sys.exit(f"cannot ask about {tag}: {asked.stderr}")
        return False
    if asked.stdout.split("\n")[:-1] != [f"{file} {size} sha256:{sha}"]:
        sys.exit(f"{tag} is already published with something else")
    return True


def missing(bigs):
    new = [tag for tag, (file, size, sha, _) in bigs.items() if not online(tag, file, size, sha)]
    if len(new) > 1:
        sys.exit("one new big game at a time")
    return new


def publish_big(folder, tag, file, size, sha, title):
    whole, length = hashlib.sha256(), 0
    with open(file, "wb") as out:
        for piece in sorted(Path(folder).glob("piece.[0-9][0-9][0-9]")):
            data = piece.read_bytes()
            whole.update(data)
            length += len(data)
            out.write(data)
    if length != size or whole.hexdigest() != sha:
        sys.exit(f"{file} is not the one that was approved")
    if os.environ.get("DRY_RUN"):
        return
    subprocess.run(["gh", "release", "create", tag, file, "-R", REPO, "--latest=false", "--title", title, "--notes", "A game for CryBox OS, installed from its store. Licenses are inside the package."], check=True)
    os.remove(file)


def show(path):
    text = Path(path).read_bytes()
    _, number, size, name, notes, _, (_, games, bigs) = read(text)
    sha = hashlib.sha256(text).hexdigest()
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"request={sha}\ntitle={name} ({number})\nbig={''.join(missing(bigs))}\n")
    escape = lambda s: re.sub(r"([\\`*_{}\[\]()<>#|!@&])", r"\\\1", s)
    plain = escape(f"{name}\n\n{notes}")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
        out.write(f"## {plain}\n\nNumber {number}, {size / 1e6:.0f} MB. Request `{sha}`\n")
        if games:
            out.write("\nGames in the store:\n\n" + "".join(f"- {escape(game)}\n" for game in games))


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


def sign(folder, big=None):
    folder = Path(folder)
    text = (folder / "catalog.txt").read_bytes()
    if hashlib.sha256(text).hexdigest() != os.environ["REQUEST"]:
        sys.exit("the candidate is not the version that was approved")
    _, number, size, name, notes, blocks, (games, _, bigs) = read(text)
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
    for file, (length, sha) in games.items():
        data = (folder / "games" / file).read_bytes()
        if len(data) != length or hashlib.sha256(data).hexdigest() != sha:
            sys.exit(f"{file} is not the one that was approved")
        Path(file).write_bytes(data)
    for tag in missing(bigs):
        publish_big(big, tag, *bigs[tag])
    Path("catalogue").write_bytes(signed(text))
    if os.environ.get("DRY_RUN"):
        return
    subprocess.run(["gh", "release", "create", f"v{number}", image, *games, "catalogue", "-R", REPO, "--latest", "--title", name, "--notes", notes or name], check=True)


{"show": show, "sign": sign}[sys.argv[1]](*sys.argv[2:])
