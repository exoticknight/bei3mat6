#!/usr/bin/env python3
"""Regenerate the fixed, synthetic KeePassXC interoperability database."""
import argparse
import base64
import hashlib
import subprocess
import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET

PASSWORD = "Synthetic-KeePassXC-fixture-2026"
ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "internal/transfercodec/testdata/keepassxc-2.8.0-complete.kdbx"


def node(parent, name, value=None, **attributes):
    child = ET.SubElement(parent, name, attributes)
    child.text = value
    return child


def identifier(number):
    return base64.b64encode(number.to_bytes(16, "big")).decode("ascii")


def group(parent, number, name, notes=""):
    item = node(parent, "Group")
    node(item, "UUID", identifier(number))
    node(item, "Name", name)
    node(item, "Notes", notes)
    return item


def entry(parent, number, values, modified, tags="", attachment=None):
    item = node(parent, "Entry")
    node(item, "UUID", identifier(number))
    node(item, "Tags", tags)
    times = node(item, "Times")
    for field, value in (
        ("CreationTime", "2024-01-01T01:02:03Z"),
        ("LastModificationTime", modified),
        ("LastAccessTime", "2024-03-01T01:02:03Z"),
        ("ExpiryTime", "2035-01-01T00:00:00Z"),
        ("LocationChanged", "2024-01-01T01:02:03Z"),
        ("Expires", "False"),
        ("UsageCount", "0"),
    ):
        node(times, field, value)
    for key, value, protected in values:
        field = node(item, "String")
        node(field, "Key", key)
        node(field, "Value", value, **({"ProtectInMemory": "True"} if protected else {}))
    if attachment:
        name, ref = attachment
        field = node(item, "Binary")
        node(field, "Key", name)
        node(field, "Value", Ref=str(ref))
    return item


def fixture_xml(path):
    document = ET.Element("KeePassFile")
    meta = node(document, "Meta")
    node(meta, "Generator", "bei3mat6 synthetic fixture source")
    node(meta, "DatabaseName", "Synthetic KeePassXC Fixture")
    node(meta, "RecycleBinEnabled", "True")
    node(meta, "RecycleBinUUID", identifier(4))
    protection = node(meta, "MemoryProtection")
    node(protection, "ProtectPassword", "True")
    binaries = node(meta, "Binaries")
    for number, data in enumerate((b"synthetic current attachment\n\x00\xff", b"synthetic historical attachment\n")):
        node(binaries, "Binary", base64.b64encode(data).decode("ascii"), ID=str(number), Compressed="False")
    root = group(node(document, "Root"), 1, "Fixture")
    team = group(group(root, 2, "合成团队"), 3, "例子", "合成分组备注")
    standard = [
        ("Title", "合成登录 & 标点", False),
        ("UserName", "fixture@example.invalid", False),
        ("URL", "https://example.invalid/login?x=1&y=2", False),
    ]
    login = entry(team, 10, standard + [
        ("Password", "Synthetic-current-password!", True),
        ("Notes", "合成第一行\n第二行 <标签>", False),
        ("Client ID", "synthetic-client", False),
        ("Recovery PIN", "2468", True),
        ("otp", "otpauth://totp/Synthetic:fixture%40example.invalid?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic&algorithm=SHA256&digits=8&period=45", True),
    ], "2024-02-02T01:02:03Z", "Favorite;synthetic-tag", ("当前附件.bin", 0))
    entry(node(login, "History"), 10, standard + [
        ("Password", "Synthetic-previous-password!", True),
        ("Notes", "合成旧备注", False),
        ("otp", "otpauth://totp/Synthetic:old?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic", True),
    ], "2024-02-01T01:02:03Z", attachment=("历史附件.txt", 1))
    entry(team, 11, [("Title", "合成空字段", False), ("Notes", "合成无登录备注", False)], "2024-02-02T01:02:03Z")
    entry(group(root, 4, "Recycle Bin"), 12, [("Title", "合成回收站", False)], "2024-02-02T01:02:03Z")
    ET.ElementTree(document).write(path, encoding="utf-8", xml_declaration=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    version = subprocess.check_output([cli, "--version"], text=True).strip()
    if version != "KeePassXC 2.8.0":
        raise SystemExit(f"当前样本固定来源为 KeePassXC 2.8.0，实际为 {version}")
    with tempfile.TemporaryDirectory(prefix="b3-keepassxc-") as scratch:
        source = Path(scratch) / "synthetic.xml"
        database = Path(scratch) / "synthetic.kdbx"
        fixture_xml(source)
        subprocess.run([cli, "import", "--quiet", "--set-password", source, database],
                       input=f"{PASSWORD}\n{PASSWORD}\n", text=True, check=True)
        login = subprocess.check_output(
            [cli, "show", "--quiet", "-a", "UserName", database, "合成团队/例子/合成登录 & 标点"],
            input=f"{PASSWORD}\n", text=True,
        )
        if login.strip() != "fixture@example.invalid":
            raise SystemExit("KeePassXC 读回的合成账号不符，保留原样本")
        data = database.read_bytes()
    args.output.write_bytes(data)
    print(f"{version} · SHA-256 {hashlib.sha256(data).hexdigest()} · {args.output}")


if __name__ == "__main__":
    main()
