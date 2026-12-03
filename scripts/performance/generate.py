"""重新生成 F14.2 专用的确定性合成资料，写入需指定官方 KeePassXC CLI。"""
import argparse
import base64
import hashlib
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib
from xml.etree import ElementTree as ET

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("fixture", ROOT / "scripts/generate-keepassxc-fixture.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
PASSWORD = "Synthetic-F14-performance-only"
FIXED = ROOT / "internal/transfercodec/testdata/keepassxc-performance-v1.kdbx"


def png(index):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    pixels = hashlib.shake_256(f"bei3mat6-f14-photo-{index}".encode()).digest(96 * 96)
    rows = b"".join(b"\0" + pixels[i:i+96] for i in range(0, len(pixels), 96))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 96, 96, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def generate(cli):
    if subprocess.check_output([cli, "--version"], text=True).strip() != "KeePassXC 2.8.0":
        raise ValueError("需要 KeePassXC 2.8.0")
    doc = ET.Element("KeePassFile")
    meta = fixture.node(doc, "Meta")
    fixture.node(meta, "Generator", "bei3mat6 F14.2 v1")
    fixture.node(meta, "DatabaseName", "Synthetic photos")
    blobs = fixture.node(meta, "Binaries")
    root = fixture.group(fixture.node(doc, "Root"), 1, "Synthetic")
    for i in range(128):
        att = None
        if i < 16:
            data = base64.b64encode(png(i)).decode("ascii")
            fixture.node(blobs, "Binary", data, ID=str(i), Compressed="False")
            att = (f"photo-{i:03}.png", i)
        fixture.entry(root, 10+i, [("Title", f"record-{i:03}", False),
                                    ("UserName", f"synthetic-{i}@example.invalid", False)],
                      "2025-01-01T00:00:00Z", attachment=att)
    with tempfile.TemporaryDirectory() as tmp:
        xml, db = Path(tmp)/"source.xml", Path(tmp)/"fixture.kdbx"
        ET.ElementTree(doc).write(xml, encoding="utf-8", xml_declaration=True)
        subprocess.run([cli, "import", "-q", "--set-password", xml, db],
                       input=(PASSWORD+"\n")*2, text=True, check=True)
        FIXED.write_bytes(db.read_bytes())
    print(hashlib.sha256(FIXED.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli")
    generate(parser.parse_args().cli)
