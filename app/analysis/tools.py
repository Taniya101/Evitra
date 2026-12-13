"""Forensic analysis tools. These run ONLY inside the sandboxed worker.

Every tool is deterministic — the same input gives the same output, byte for
byte — so another examiner can re-run it and get an identical output hash
(ACPO Principle 3). No AI, no network, nothing random.

This module must not import anything from the EviTra web app.
"""
import base64
import hashlib
import io
import ipaddress
import math
import os
import re

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
MAX_SCAN_BYTES = 64 * 1024 * 1024        # strings/IOC scanning looks at the first 64 MB


class Tool:
    name = ""
    label = ""
    description = ""
    selftest = False

    def version(self) -> str:
        return "1.0"

    def prepare(self) -> None:
        """Import libraries / compile rules. Runs before the sandbox hook is installed."""

    def run(self, data: bytes, params: dict, filename: str) -> dict:
        raise NotImplementedError


# ---------------------------------------------------------------- metadata

class Metadata(Tool):
    name = "metadata"
    label = "Metadata & EXIF"
    description = "Image format, dimensions, EXIF tags, camera, timestamps and GPS position."

    def version(self) -> str:
        import PIL
        return f"1.0 (Pillow {PIL.__version__})"

    def prepare(self) -> None:
        from PIL import ExifTags, Image  # noqa: F401
        Image.init()                      # load every format plugin before the sandbox locks imports

    def run(self, data, params, filename):
        from PIL import ExifTags, Image, UnidentifiedImageError
        try:
            img = Image.open(io.BytesIO(data))
        except UnidentifiedImageError:
            return {"image": False, "note": "Not an image format Pillow recognises; no EXIF to read."}
        result = {"image": True, "format": img.format, "mode": img.mode,
                  "width": img.width, "height": img.height, "exif": {}, "gps": None}
        exif = img.getexif()
        for tag_id, value in exif.items():
            name = ExifTags.TAGS.get(tag_id, f"0x{tag_id:04x}")
            result["exif"][name] = _clean_value(value)
        for ifd_id in (ExifTags.IFD.Exif,):
            for tag_id, value in exif.get_ifd(ifd_id).items():
                result["exif"][ExifTags.TAGS.get(tag_id, f"0x{tag_id:04x}")] = _clean_value(value)
        gps = exif.get_ifd(ExifTags.IFD.GPSInfo)
        if gps:
            named = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps.items()}
            result["gps"] = {"raw": {str(k): _clean_value(v) for k, v in named.items()}}
            lat = _gps_decimal(named.get("GPSLatitude"), named.get("GPSLatitudeRef"))
            lon = _gps_decimal(named.get("GPSLongitude"), named.get("GPSLongitudeRef"))
            if lat is not None and lon is not None:
                result["gps"]["latitude"], result["gps"]["longitude"] = round(lat, 6), round(lon, 6)
        result["exif"] = dict(sorted(result["exif"].items()))
        return result


def _clean_value(value):
    if isinstance(value, bytes):
        text = value.rstrip(b"\x00")
        return text.decode("utf-8", "replace")[:300] if all(32 <= b < 127 for b in text) else f"<{len(value)} bytes>"
    if isinstance(value, tuple):
        return [_clean_value(v) for v in value][:20]
    if isinstance(value, (int, str)):
        return value if not isinstance(value, str) else value[:300]
    try:
        return round(float(value), 6)
    except (TypeError, ValueError):
        return str(value)[:300]


def _gps_decimal(dms, ref):
    try:
        degrees, minutes, seconds = (float(x) for x in dms)
    except (TypeError, ValueError):
        return None
    value = degrees + minutes / 60 + seconds / 3600
    return -value if str(ref).upper() in ("S", "W") else value


# ---------------------------------------------------------------- strings & IOCs

IOC_PATTERNS = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>()\[\]{}]{4,300}", re.I),
    "email": re.compile(r"\b[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,24}\b", re.I),
    # UPI handles look like name@bank — an @ with no dot after it (common in Indian payment fraud)
    "upi_id": re.compile(r"\b[a-z0-9._-]{2,256}@(?:ok)?[a-z]{2,32}(?![\w-]|\.\w)", re.I),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "bitcoin": re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "ethereum": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "phone_in": re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"),
}


class StringsIOCs(Tool):
    name = "strings"
    label = "Strings & IOCs"
    description = ("Readable text (ASCII and UTF-16) plus indicators: URLs, emails, UPI IDs, IPv4 "
                   "addresses, Indian phone numbers, Bitcoin and Ethereum addresses.")

    def run(self, data, params, filename):
        min_len = max(4, min(int(params.get("min_length", 6)), 64))
        scan = data[:MAX_SCAN_BYTES]
        ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
        found = [(m.start(), m.group().decode("ascii")) for m in ascii_re.finditer(scan)]
        found += [(m.start(), m.group().decode("utf-16-le")) for m in utf16_re.finditer(scan)]
        found.sort()

        iocs = {k: {} for k in IOC_PATTERNS}
        for offset, text in found:
            for kind, pattern in IOC_PATTERNS.items():
                for m in pattern.finditer(text):
                    value = m.group()
                    if kind == "url":
                        value = value.rstrip(".,;:!?")
                    if kind == "ipv4" and not _valid_ip(value):
                        continue
                    if kind == "upi_id" and IOC_PATTERNS["email"].fullmatch(value):
                        continue
                    iocs[kind].setdefault(value, offset)
        return {
            "scanned_bytes": len(scan), "truncated_scan": len(data) > MAX_SCAN_BYTES,
            "min_length": min_len, "string_count": len(found),
            "strings": [{"offset": o, "text": t[:500]} for o, t in found[:5000]],
            "strings_truncated": len(found) > 5000,
            "iocs": {k: [{"value": v, "first_offset": o} for v, o in sorted(d.items(), key=lambda x: x[1])][:500]
                     for k, d in iocs.items()},
        }


def _valid_ip(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return not (ip.is_unspecified or str(ip).startswith("0."))


# ---------------------------------------------------------------- entropy

class Entropy(Tool):
    name = "entropy"
    label = "Entropy"
    description = "Shannon entropy overall and per block — high values suggest encryption, compression or packing."

    def run(self, data, params, filename):
        block = 64 * 1024
        blocks = []
        step = max(1, math.ceil(len(data) / block / 256)) * block   # at most ~256 samples
        for start in range(0, len(data), step):
            blocks.append({"offset": start, "entropy": round(_shannon(data[start:start + block]), 4)})
        overall = round(_shannon(data), 4)
        high = sum(1 for b in blocks if b["entropy"] >= 7.5)
        return {
            "overall": overall, "max": 8.0, "block_size": block, "blocks": blocks,
            "high_entropy_blocks": high,
            "assessment": ("Very high — consistent with encryption or strong compression" if overall >= 7.5 else
                           "High — compressed data or media" if overall >= 6.5 else
                           "Moderate — mixed content" if overall >= 4.5 else "Low — text or structured data"),
        }


def _shannon(chunk: bytes) -> float:
    if not chunk:
        return 0.0
    counts = [0] * 256
    for b in chunk:
        counts[b] += 1
    n = len(chunk)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


# ---------------------------------------------------------------- error level analysis

class ErrorLevelAnalysis(Tool):
    name = "ela"
    label = "Error Level Analysis"
    description = ("Re-saves a JPEG at a known quality and maps the difference. Regions edited after the "
                   "last save often stand out. An indicator for the examiner, never proof on its own.")

    def version(self) -> str:
        import PIL
        return f"1.0 (Pillow {PIL.__version__})"

    def prepare(self) -> None:
        from PIL import Image, ImageChops  # noqa: F401
        Image.init()

    def run(self, data, params, filename):
        from PIL import Image, ImageChops, UnidentifiedImageError
        quality = max(50, min(int(params.get("quality", 90)), 98))
        try:
            original = Image.open(io.BytesIO(data))
            original.load()
        except UnidentifiedImageError:
            return {"applicable": False, "note": "Not an image."}
        if original.format != "JPEG":
            return {"applicable": False, "note": f"ELA is meaningful for JPEG images; this is {original.format}."}
        rgb = original.convert("RGB")
        buf = io.BytesIO()
        rgb.save(buf, "JPEG", quality=quality)
        resaved = Image.open(io.BytesIO(buf.getvalue())).convert("RGB")
        diff = ImageChops.difference(rgb, resaved)
        max_diff = max(high for _, high in diff.getextrema()) or 1
        scale = 255.0 / max_diff
        ela = diff.point(lambda v: min(255, int(v * scale)))
        ela.thumbnail((800, 800))
        out = io.BytesIO()
        ela.save(out, "PNG", optimize=False)
        return {"applicable": True, "quality": quality, "max_difference": max_diff,
                "width": original.width, "height": original.height,
                "ela_png_base64": base64.b64encode(out.getvalue()).decode()}


# ---------------------------------------------------------------- YARA

class Yara(Tool):
    name = "yara"
    label = "YARA scan"
    description = ("Matches the file against EviTra's YARA rules (test signatures, packers, injection APIs, "
                   "encoded PowerShell, ransom notes). Report-only — evidence is never quarantined or deleted.")

    def __init__(self):
        self._rules = None
        self._rules_hash = ""

    def _rule_files(self):
        return sorted(f for f in os.listdir(RULES_DIR) if f.endswith(".yar"))

    def version(self) -> str:
        import yara
        digest = hashlib.sha256()
        for f in self._rule_files():
            with open(os.path.join(RULES_DIR, f), "rb") as fh:
                digest.update(fh.read())
        return f"yara {yara.__version__}, rules {digest.hexdigest()[:12]}"

    def prepare(self) -> None:
        import yara
        self._rules = yara.compile(filepaths={f: os.path.join(RULES_DIR, f) for f in self._rule_files()})

    def run(self, data, params, filename):
        matches = self._rules.match(data=data, timeout=15)
        return {"rule_files": self._rule_files(), "match_count": len(matches), "matches": [
            {"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags),
             "description": m.meta.get("description", ""), "severity": m.meta.get("severity", ""),
             "strings": sorted({s.identifier for s in m.strings})}
            for m in sorted(matches, key=lambda m: m.rule)]}


# ---------------------------------------------------------------- hex viewer

class HexView(Tool):
    name = "hex"
    label = "Hex viewer"
    description = "Raw bytes as hexadecimal and ASCII, 4 KB at a time — for checking headers, footers and embedded data by eye."

    def run(self, data, params, filename):
        offset = max(0, min(int(params.get("offset", 0)), max(len(data) - 1, 0)))
        offset -= offset % 16
        chunk = data[offset:offset + 4096]
        rows = []
        for i in range(0, len(chunk), 16):
            line = chunk[i:i + 16]
            rows.append({"o": offset + i, "h": " ".join(f"{b:02x}" for b in line),
                         "a": "".join(chr(b) if 32 <= b < 127 else "." for b in line)})
        return {"offset": offset, "length": len(chunk), "file_size": len(data), "rows": rows,
                "tail_hex": " ".join(f"{b:02x}" for b in data[-32:])}


# ---------------------------------------------------------------- email headers

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_AUTH = re.compile(r"\b(spf|dkim|dmarc)=(\w+)", re.I)


class EmailHeaders(Tool):
    name = "email"
    label = "Email header analysis"
    description = ("Parses an .eml message: sender, Reply-To and Return-Path mismatches, SPF/DKIM/DMARC "
                   "results, the Received chain with IPs, links and attachment hashes — for phishing cases.")

    def prepare(self):
        import email
        import email.policy
        email.message_from_bytes(b"From: a <a@b.c>\nTo: x@y.z\nSubject: warm\n\nbody", policy=email.policy.default)

    def run(self, data, params, filename):
        import email
        import email.policy
        import email.utils
        msg = email.message_from_bytes(data, policy=email.policy.default)
        if not (msg.get("From") or msg.get("Received")):
            return {"is_email": False, "note": "No email headers found."}

        def domain(value):
            addr = email.utils.parseaddr(str(value or ""))[1]
            return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""

        from_name, from_addr = email.utils.parseaddr(str(msg.get("From", "")))
        headers = {h: str(msg.get(h, ""))[:300] for h in
                   ("From", "To", "Cc", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID", "X-Mailer")}
        hops = []
        for i, value in enumerate(reversed(msg.get_all("Received") or [])):
            text = " ".join(str(value).split())
            hops.append({"hop": i + 1, "text": text[:400], "ips": [ip for ip in _IP.findall(text) if _valid_ip(ip)]})
        auth = {}
        for value in (msg.get_all("Authentication-Results") or []) + (msg.get_all("Received-SPF") or []):
            for mech, result in _AUTH.findall(str(value)):
                auth.setdefault(mech.lower(), result.lower())
            if str(value).lower().startswith(("pass", "fail", "softfail", "neutral", "none")):
                auth.setdefault("spf", str(value).split()[0].lower())

        warnings = []
        fd = domain(msg.get("From"))
        if msg.get("Reply-To") and domain(msg.get("Reply-To")) not in ("", fd):
            warnings.append(f"Reply-To domain ({domain(msg.get('Reply-To'))}) differs from From ({fd}).")
        if msg.get("Return-Path") and domain(msg.get("Return-Path")) not in ("", fd):
            warnings.append(f"Return-Path domain ({domain(msg.get('Return-Path'))}) differs from From ({fd}).")
        if "@" in from_name and from_name.strip().lower() != from_addr.lower():
            warnings.append("The display name contains a different email address than the real sender.")
        for mech in ("spf", "dkim", "dmarc"):
            if auth.get(mech) in ("fail", "softfail", "permerror"):
                warnings.append(f"{mech.upper()} {auth[mech]}.")

        urls, attachments = set(), []
        for part in msg.walk():
            if part.is_multipart():
                continue
            payload = part.get_payload(decode=True) or b""
            if part.get_filename():
                attachments.append({"filename": part.get_filename()[:200], "type": part.get_content_type(),
                                    "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
            elif part.get_content_maintype() == "text":
                text = payload.decode(part.get_content_charset() or "utf-8", "replace")
                urls.update(u.rstrip(".,;:!?\"')") for u in IOC_PATTERNS["url"].findall(text))
        return {"is_email": True, "headers": headers, "received": hops, "auth": auth, "warnings": warnings,
                "urls": sorted(urls)[:200], "attachments": attachments}


# ---------------------------------------------------------------- PDF inspector

PDF_KEYWORDS = ("/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA",
                "/AcroForm", "/URI", "/SubmitForm", "/ObjStm", "/Encrypt", "/Page")
PDF_RISKY = {"/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA"}
_PDF_NAME = re.compile(rb"/[A-Za-z0-9#]+")


class PdfInspector(Tool):
    name = "pdf"
    label = "PDF inspector"
    description = ("Counts the PDF features attackers abuse — JavaScript, auto-open actions, launch commands, "
                   "embedded files — detects obfuscated names, and lists linked URLs. Nothing is rendered.")

    def run(self, data, params, filename):
        if not data.startswith(b"%PDF-"):
            return {"is_pdf": False, "note": "No PDF header at the start of the file."}
        counts = {k: 0 for k in PDF_KEYWORDS}
        obfuscated = 0
        for m in _PDF_NAME.finditer(data):
            raw = m.group()
            name = raw
            if b"#" in raw:
                try:
                    name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda x: bytes([int(x.group(1), 16)]), raw)
                    obfuscated += name != raw
                except ValueError:
                    pass
            key = name.decode("latin-1")
            if key in counts:
                counts[key] += 1
        structure = {k: data.count(k.encode()) for k in ("obj", "endobj", "stream", "endstream", "xref", "trailer", "%%EOF")}
        uris = sorted({u.decode("latin-1")[:300] for u in re.findall(rb"/URI\s*\(([^)]{1,400})\)", data)})[:100]
        risky = {k: v for k, v in counts.items() if k in PDF_RISKY and v}
        level = "high" if (risky.keys() & {"/JS", "/JavaScript", "/Launch"} or obfuscated) else \
                "medium" if risky else "low"
        return {"is_pdf": True, "version": data[5:8].decode("latin-1", "replace"), "keywords": counts,
                "structure": structure, "obfuscated_names": obfuscated, "risky": risky, "uris": uris,
                "risk": level, "incremental_updates": max(structure["%%EOF"] - 1, 0)}


# ---------------------------------------------------------------- archive inspector

EXECUTABLE_EXT = {"exe", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta",
                  "lnk", "msi", "jar", "apk", "sh", "iso", "img"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp4"}


class ArchiveInspector(Tool):
    name = "archive"
    label = "Archive inspector"
    description = ("Lists a ZIP's contents WITHOUT extracting it: compression ratios (zip-bomb check), "
                   "encrypted entries, path traversal, executables, double extensions and Office macros.")

    def prepare(self):
        import zipfile  # noqa: F401

    def run(self, data, params, filename):
        import zipfile
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            return {"is_archive": False, "note": "Not a ZIP container (zip, docx, xlsx, apk, jar…)."}
        infos = zf.infolist()
        total_c = sum(i.compress_size for i in infos)
        total_u = sum(i.file_size for i in infos)
        entries, findings = [], []
        names = {i.filename for i in infos}
        for i in infos[:5000]:
            flags = []
            parts = i.filename.lower().rsplit("/", 1)[-1].split(".")
            ext = parts[-1] if len(parts) > 1 else ""
            ratio = (i.file_size / i.compress_size) if i.compress_size else 0
            if i.flag_bits & 0x1:
                flags.append("encrypted")
            if i.filename.startswith(("/", "\\")) or ".." in i.filename.replace("\\", "/").split("/"):
                flags.append("path traversal")
            if ext in EXECUTABLE_EXT:
                flags.append("executable")
            if len(parts) > 2 and parts[-2] in DOC_EXT and ext in EXECUTABLE_EXT:
                flags.append("double extension")
            if ratio > 100:
                flags.append("extreme compression")
            if ext in ("zip", "rar", "7z", "gz", "iso"):
                flags.append("nested archive")
            entries.append({"name": i.filename[:300], "size": i.file_size, "compressed": i.compress_size,
                            "ratio": round(ratio, 1), "modified": "%04d-%02d-%02d %02d:%02d:%02d" % i.date_time,
                            "flags": flags})
            findings += [f"{f}: {i.filename[:120]}" for f in flags]
        office = next((k for k, v in (("Word document", "word/document.xml"), ("Excel workbook", "xl/workbook.xml"),
                                       ("PowerPoint", "ppt/presentation.xml"), ("Android app (APK)", "AndroidManifest.xml"),
                                       ("Java archive", "META-INF/MANIFEST.MF")) if v in names), None)
        macros = [n for n in names if n.lower().endswith("vbaproject.bin")]
        overall = round(total_u / total_c, 1) if total_c else 0
        if overall > 100 or total_u > 10 * 1024 ** 3:
            findings.insert(0, f"Possible zip bomb: expands to {total_u:,} bytes (ratio {overall}:1).")
        if macros:
            findings.insert(0, "Contains VBA macros (" + ", ".join(sorted(macros)) + ").")
        return {"is_archive": True, "entry_count": len(infos), "shown": len(entries), "compressed_total": total_c,
                "uncompressed_total": total_u, "ratio": overall, "container": office, "macros": sorted(macros),
                "findings": findings[:200], "entries": entries, "comment": zf.comment.decode("latin-1")[:300]}


# ---------------------------------------------------------------- SQLite inspector

class SqliteInspector(Tool):
    name = "sqlite"
    label = "SQLite inspector"
    description = ("Opens a SQLite database read-only in memory: tables, row counts and samples, and "
                   "recognises Android SMS (mmssms.db) and WhatsApp (msgstore.db) messages.")

    def __init__(self):
        self._conn = None

    def prepare(self):
        import sqlite3
        # Connected BEFORE the sandbox hook (which blocks sqlite3.connect); evidence is loaded later.
        self._conn = sqlite3.connect(":memory:")

    def run(self, data, params, filename):
        import datetime
        if not data.startswith(b"SQLite format 3\x00"):
            return {"is_sqlite": False, "note": "No SQLite header at the start of the file."}
        conn = self._conn
        conn.deserialize(data)
        conn.execute("PRAGMA query_only = ON")
        steps = {"n": 0}

        def guard():
            steps["n"] += 1
            return 1 if steps["n"] > 20000 else 0      # abort runaway queries (a non-zero return stops SQLite)
        conn.set_progress_handler(guard, 1000)

        def q(sql, args=()):
            return conn.execute(sql, args).fetchall()

        tables = []
        for (name,) in q("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")[:200]:
            ident = '"' + name.replace('"', '""') + '"'
            cols = [r[1] for r in q(f"PRAGMA table_info({ident})")]   # nosec B608 — identifier quoted
            try:
                count = q(f"SELECT COUNT(*) FROM {ident}")[0][0]      # nosec B608
                sample = [[_cell(v) for v in row] for row in q(f"SELECT * FROM {ident} LIMIT 5")]  # nosec B608
            except Exception as exc:  # noqa: BLE001
                count, sample = None, [[f"unreadable: {type(exc).__name__}"]]
            tables.append({"name": name, "columns": cols, "rows": count, "sample": sample})

        names = {t["name"] for t in tables}
        messages, kind = [], None
        if "sms" in names:
            kind = "Android SMS (mmssms.db)"
            for addr, date, typ, body in q("SELECT address, date, type, body FROM sms ORDER BY date LIMIT 200"):
                messages.append({"party": _cell(addr), "time": _epoch_ms(date, datetime),
                                 "direction": {1: "received", 2: "sent"}.get(typ, str(typ)), "text": _cell(body, 500)})
        elif "messages" in names:
            cols = next(t["columns"] for t in tables if t["name"] == "messages")
            if {"key_remote_jid", "data", "timestamp", "key_from_me"} <= set(cols):
                kind = "WhatsApp (msgstore.db)"
                for jid, text, ts, me in q("SELECT key_remote_jid, data, timestamp, key_from_me FROM messages "
                                           "ORDER BY timestamp LIMIT 200"):
                    messages.append({"party": _cell(jid), "time": _epoch_ms(ts, datetime),
                                     "direction": "sent" if me else "received", "text": _cell(text, 500)})
        return {"is_sqlite": True, "table_count": len(tables), "tables": tables, "recognised": kind,
                "messages": messages}


def _cell(value, limit=120):
    if value is None:
        return None
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    return str(value)[:limit] if isinstance(value, str) else value


def _epoch_ms(value, datetime):
    try:
        return datetime.datetime.fromtimestamp(int(value) / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value)


# ---------------------------------------------------------------- self-test tools
# Deliberately hostile "tools" used ONLY by the test suite to prove the sandbox
# contains them. The parent only allows them when ANALYSIS_ALLOW_SELFTEST is on.

class _SelfTest(Tool):
    selftest = True


class CpuSpin(_SelfTest):
    name = "selftest.cpu_spin"

    def run(self, data, params, filename):
        while True:
            pass


class MemoryBomb(_SelfTest):
    name = "selftest.memory_bomb"

    def run(self, data, params, filename):
        return {"size": len(bytearray(8 * 1024 * 1024 * 1024))}


class Network(_SelfTest):
    name = "selftest.network"

    def run(self, data, params, filename):
        import socket
        socket.create_connection(("1.1.1.1", 80), timeout=3)
        return {"connected": True}


class Subprocess(_SelfTest):
    name = "selftest.subprocess"

    def run(self, data, params, filename):
        import subprocess  # nosec B404
        return {"out": subprocess.run(["id"], capture_output=True, check=False).stdout.decode()}  # nosec


class WriteFile(_SelfTest):
    name = "selftest.write_file"

    def run(self, data, params, filename):
        with open("planted.txt", "w") as f:
            f.write("pwned")
        return {"written": True}


class ReadEnvironment(_SelfTest):
    name = "selftest.environment"

    def run(self, data, params, filename):
        return {"environment": dict(os.environ)}


class OutputFlood(_SelfTest):
    name = "selftest.output_flood"

    def run(self, data, params, filename):
        return {"junk": "A" * (64 * 1024 * 1024)}


class Crash(_SelfTest):
    name = "selftest.crash"

    def run(self, data, params, filename):
        os.abort()


class NativeCode(_SelfTest):
    name = "selftest.native_code"

    def run(self, data, params, filename):
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
        return {"pid": libc.getpid()}


class Sleep(_SelfTest):
    name = "selftest.sleep"

    def run(self, data, params, filename):
        import time
        time.sleep(600)
        return {}


class Echo(_SelfTest):
    name = "selftest.echo"

    def run(self, data, params, filename):
        return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


# ---------------------------------------------------------------- registry

TOOLS = {t.name: t for t in (Metadata(), StringsIOCs(), HexView(), Entropy(), ErrorLevelAnalysis(),
                              EmailHeaders(), PdfInspector(), ArchiveInspector(), SqliteInspector(), Yara())}
SELFTEST = {t.name: t for t in (CpuSpin(), MemoryBomb(), Network(), Subprocess(), WriteFile(),
                                ReadEnvironment(), OutputFlood(), Crash(), NativeCode(), Sleep(), Echo())}


def get(name: str, allow_selftest: bool = False) -> Tool:
    if name in TOOLS:
        return TOOLS[name]
    if allow_selftest and name in SELFTEST:
        return SELFTEST[name]
    raise KeyError(f"unknown tool: {name}")
