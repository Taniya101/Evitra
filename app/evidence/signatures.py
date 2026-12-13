"""File-signature (magic byte) detection.

The extension is chosen by whoever named the file; the first bytes are not.
A mismatch (e.g. an .exe renamed to .jpg) is flagged for the examiner.
"""
SIGNATURES = [
    (b"EVF\x09\x0d\x0a\xff\x00", "EnCase evidence file (E01)", {"e01", "ex01"}),
    (b"\xff\xd8\xff", "JPEG image", {"jpg", "jpeg"}),
    (b"\x89PNG\r\n\x1a\n", "PNG image", {"png"}),
    (b"GIF87a", "GIF image", {"gif"}),
    (b"GIF89a", "GIF image", {"gif"}),
    (b"%PDF-", "PDF document", {"pdf"}),
    (b"PK\x03\x04", "ZIP container (zip/docx/xlsx/apk…)", {"zip", "docx", "xlsx", "pptx", "apk", "jar", "odt"}),
    (b"Rar!\x1a\x07", "RAR archive", {"rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", {"7z"}),
    (b"\x1f\x8b", "GZIP archive", {"gz", "tgz"}),
    (b"MZ", "Windows executable (PE)", {"exe", "dll", "sys", "scr"}),
    (b"\x7fELF", "ELF executable", {"elf", "so", "bin"}),
    (b"SQLite format 3\x00", "SQLite database", {"db", "sqlite", "sqlite3"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 (legacy Office / MSG)", {"doc", "xls", "ppt", "msg"}),
    (b"ID3", "MP3 audio", {"mp3"}),
    (b"RIFF", "RIFF container (WAV/AVI)", {"wav", "avi"}),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture", {"pcap"}),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture", {"pcapng"}),
]


def detect(head: bytes, filename: str) -> tuple[str, bool]:
    """Return (description, extension_mismatch)."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    for magic, description, extensions in SIGNATURES:
        if head.startswith(magic):
            return description, bool(ext) and ext not in extensions
    if len(head) >= 8 and head[4:8] == b"ftyp":
        return "MP4/MOV video", ext not in {"mp4", "mov", "m4a", "3gp", "heic"}
    if head and _looks_like_text(head):
        return "Plain text", ext not in TEXT_EXTENSIONS and ext != ""
    return "Unknown / raw data", False


TEXT_EXTENSIONS = {"txt", "csv", "log", "json", "xml", "html", "htm", "md", "eml", "ini", "cfg", "yaml", "yml",
                   "ps1", "bat", "sh", "py", "js", "vbs"}


def _looks_like_text(head: bytes) -> bool:
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch.isprintable() or ch in "\r\n\t" for ch in text)
