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
    "upi_id": re.compile(r"\b[a-z0-9._-]{2,256}@(?:ok)?[a-z]{2,32}\b(?!\.)", re.I),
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

TOOLS = {t.name: t for t in (Metadata(), StringsIOCs(), Entropy(), ErrorLevelAnalysis(), Yara())}
SELFTEST = {t.name: t for t in (CpuSpin(), MemoryBomb(), Network(), Subprocess(), WriteFile(),
                                ReadEnvironment(), OutputFlood(), Crash(), NativeCode(), Sleep(), Echo())}


def get(name: str, allow_selftest: bool = False) -> Tool:
    if name in TOOLS:
        return TOOLS[name]
    if allow_selftest and name in SELFTEST:
        return SELFTEST[name]
    raise KeyError(f"unknown tool: {name}")
