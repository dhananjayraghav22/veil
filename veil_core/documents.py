"""Get the text out of documents so it can be scanned.

Supported with the standard library only:
  PDF          text in content streams (Tj/TJ), Flate-compressed or plain. Uses
               `pdftotext` or the pypdf package instead when available, which
               handle more PDFs.
  DOCX, PPTX   Office Open XML (Word, PowerPoint): body, headers, footers, comments, notes
  XLSX         Excel: every cell, row by row (numbers too, so IDs stored as numbers are seen)
  ODT/ODS/ODP  OpenDocument
  RTF          control words stripped
  text         .txt .csv .tsv .json .md .log .xml .yaml .html .eml and anything that decodes as text

Images are not handled (that would need OCR).

Documents are untrusted, so extraction never parses XML with an XML parser
(no entity expansion), caps how much it will decompress, and never runs anything
from the file.
"""

import base64
import hashlib
import html
import io
import os
import re
import shutil
import subprocess
import zipfile
import zlib

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_UNZIPPED_BYTES = 100 * 1024 * 1024
MAX_TEXT_CHARS = 20_000_000

DOC_EXTENSIONS = {".pdf", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".odt", ".ods", ".odp", ".rtf"}
TEXT_EXTENSIONS = {".txt", ".csv", ".tsv", ".json", ".md", ".log", ".xml", ".yaml", ".yml",
                   ".html", ".htm", ".eml", ".ini", ".cfg", ".conf", ".env", ".sql", ".properties"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".heic"}


class Extracted:
    def __init__(self, text=None, kind="unknown", method="", error=""):
        self.text, self.kind, self.method, self.error = text, kind, method, error

    @property
    def ok(self):
        return self.text is not None


def sniff(data, name=""):
    ext = os.path.splitext(name.lower())[1]
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:4] == b"PK\x03\x04":
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except zipfile.BadZipFile:
            return "zip"
        if "word/document.xml" in names:
            return "docx"
        if "xl/workbook.xml" in names:
            return "xlsx"
        if "ppt/presentation.xml" in names:
            return "pptx"
        if "content.xml" in names and "mimetype" in names:
            return "odf"
        return "zip"
    if data[:5] == b"{\\rtf":
        return "rtf"
    if ext in IMAGE_EXTENSIONS or data[:8] == b"\x89PNG\r\n\x1a\n" or data[:3] == b"\xff\xd8\xff" \
            or data[:4] in (b"GIF8", b"RIFF"):
        return "image"
    if b"\x00" not in data[:8192]:
        return "text"
    return "binary"


def is_document_path(path):
    """True for files the agent would send as a document rather than as text."""
    ext = os.path.splitext(path.lower())[1]
    if ext in DOC_EXTENSIONS:
        return True
    if ext in TEXT_EXTENSIONS or ext in IMAGE_EXTENSIONS:
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return False
    return head[:5] in (b"%PDF-", b"{\\rtf") or head[:4] == b"PK\x03\x04"


def extract_path(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return Extracted(None, "too-large", error="file is larger than 50 MB")
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return Extracted(None, error=str(e))
    return extract_bytes(data, os.path.basename(path), path=path)


def extract_bytes(data, name="", path=None):
    kind = sniff(data, name)
    try:
        if kind == "text":
            return Extracted(_decode(data), kind, "text")
        if kind == "pdf":
            return _pdf(data, path)
        if kind in ("docx", "xlsx", "pptx", "odf"):
            return Extracted(_ooxml(data, kind), kind, "zip-xml")
        if kind == "rtf":
            return Extracted(_rtf(_decode(data)), kind, "rtf")
    except _TooBig as e:
        return Extracted(None, kind, error=str(e))
    except Exception as e:  # noqa: BLE001 - a broken file must never crash a hook
        return Extracted(None, kind, error=f"could not read {kind}: {e}")
    return Extracted(None, kind, error=f"{kind} files are not supported")


class _TooBig(Exception):
    pass


def _decode(data):
    for enc in ("utf-8", "utf-16"):
        try:
            return data.decode(enc)[:MAX_TEXT_CHARS]
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")[:MAX_TEXT_CHARS]


# ---- Office Open XML / OpenDocument ---------------------------------------

_TAG = re.compile(r"<[^>]+>")


def _xml_text(xml):
    xml = re.sub(r"</(?:w:p|a:p|text:p|text:h|w:tr)>", "\n", xml)
    xml = re.sub(r"<(?:w:tab|w:br|a:br|text:tab|text:line-break)\b[^>]*/?>", " ", xml)
    xml = re.sub(r"</(?:w:tc|table:table-cell)>", "\t", xml)
    xml = re.sub(r"</table:table-row>", "\n", xml)
    return html.unescape(_TAG.sub("", xml))


def _xlsx(z, read):
    shared = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in re.findall(r"<si>(.*?)</si>", read("xl/sharedStrings.xml"), re.S):
            shared.append(html.unescape("".join(re.findall(r"<t[^>]*>(.*?)</t>", si, re.S))))
    out = []
    sheets = sorted(n for n in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
    for sheet in sheets:
        out.append(f"## {os.path.basename(sheet)}")
        for row in re.findall(r"<row\b[^>]*>(.*?)</row>", read(sheet), re.S):
            cells = []
            for attrs, body in re.findall(r"<c\b([^>]*)>(.*?)</c>", row, re.S):
                t = re.search(r'\bt="([^"]+)"', attrs)
                t = t.group(1) if t else ""
                if t == "inlineStr":
                    cells.append(html.unescape("".join(re.findall(r"<t[^>]*>(.*?)</t>", body, re.S))))
                    continue
                v = re.search(r"<v>(.*?)</v>", body, re.S)
                if not v:
                    continue
                v = v.group(1)
                if t == "s" and v.isdigit() and int(v) < len(shared):
                    cells.append(shared[int(v)])
                else:
                    if re.fullmatch(r"\d+\.0", v):
                        v = v[:-2]  # 123456789012.0 -> 123456789012
                    cells.append(html.unescape(v))
            out.append("\t".join(cells))
    return "\n".join(out)


def _ooxml(data, kind):
    z = zipfile.ZipFile(io.BytesIO(data))
    total = sum(i.file_size for i in z.infolist())
    if total > MAX_UNZIPPED_BYTES:
        raise _TooBig("document expands to more than 100 MB")

    def read(n):
        return z.read(n).decode("utf-8", "replace")

    if kind == "xlsx":
        return _xlsx(z, read)[:MAX_TEXT_CHARS]
    if kind == "docx":
        names = [n for n in z.namelist() if re.match(
            r"word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$", n)]
        names.sort(key=lambda n: (n != "word/document.xml", n))
    elif kind == "pptx":
        names = sorted((n for n in z.namelist() if re.match(r"ppt/(slides/slide|notesSlides/notesSlide)\d+\.xml$", n)),
                       key=lambda n: (("notes" in n), int(re.findall(r"\d+", n)[-1])))
    else:  # odf
        names = ["content.xml"] + [n for n in ("styles.xml",) if n in z.namelist()]
    return "\n".join(_xml_text(read(n)) for n in names)[:MAX_TEXT_CHARS]


# ---- RTF ------------------------------------------------------------------


def _rtf(s):
    s = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"\\(par|line|row)\b ?", "\n", s)
    s = re.sub(r"\\(tab|cell)\b ?", "\t", s)
    s = re.sub(r"\{\\\*[^{}]*\}", "", s)
    s = re.sub(r"\\[a-zA-Z]+-?\d* ?", "", s)
    return s.replace("{", "").replace("}", "").replace("\\\\", "\\")


# ---- PDF ------------------------------------------------------------------


def _pdf(data, path):
    if path and shutil.which("pdftotext"):
        try:
            out = subprocess.run(["pdftotext", "-layout", "-q", path, "-"], capture_output=True, timeout=30)
            if out.returncode == 0 and out.stdout.strip():
                return Extracted(_decode(out.stdout), "pdf", "pdftotext")
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        import pypdf  # optional
        reader = pypdf.PdfReader(io.BytesIO(data))
        text = "\n".join((p.extract_text() or "") for p in reader.pages)
        if text.strip():
            return Extracted(text[:MAX_TEXT_CHARS], "pdf", "pypdf")
    except Exception:  # noqa: BLE001 - not installed or failed
        pass
    text = _pdf_builtin(data)
    if text.strip():
        return Extracted(text, "pdf", "builtin")
    return Extracted(None, "pdf", error="no extractable text (scanned image or unusual font encoding); "
                                       "install poppler (pdftotext) or `pip install pypdf` for better PDF support")


_STREAM = re.compile(rb"stream\r?\n(.*?)(?:\r?\n)?endstream", re.S)
_PDF_STR = re.compile(rb"\((?:\\.|[^\\()]|\((?:\\.|[^\\()])*\))*\)|<[0-9A-Fa-f\s]+>|\[|\]|T[Jj*]|'|\"|Td|TD|Tm|ET", re.S)


def _pdf_unescape(b):
    b = b[1:-1]
    out, i = bytearray(), 0
    esc = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f",
           b"(": b"(", b")": b")", b"\\": b"\\"}
    while i < len(b):
        c = b[i:i + 1]
        if c == b"\\" and i + 1 < len(b):
            nxt = b[i + 1:i + 2]
            if nxt in esc:
                out += esc[nxt]
                i += 2
                continue
            m = re.match(rb"[0-7]{1,3}", b[i + 1:i + 4])
            if m:
                out.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
                continue
            i += 1
            continue
        out += c
        i += 1
    return out.decode("latin-1")


def _decode_stream(header, raw, budget):
    """Undo the common PDF stream filters: ASCIIHex, ASCII85, Flate (in the order listed)."""
    filters = re.findall(rb"/(ASCIIHexDecode|ASCII85Decode|FlateDecode|AHx|A85|Fl)\b",
                         header[header.rfind(b"<<"):] if b"<<" in header else header)
    content = raw
    for f in filters or [b"FlateDecode"]:
        try:
            if f in (b"ASCII85Decode", b"A85"):
                s = content.strip()
                s = s[2:] if s.startswith(b"<~") else s
                s = s[:s.index(b"~>")] if b"~>" in s else s
                content = base64.a85decode(re.sub(rb"\s", b"", s))
            elif f in (b"ASCIIHexDecode", b"AHx"):
                s = re.sub(rb"[\s>]", b"", content)
                content = bytes.fromhex((s + b"0" * (len(s) % 2)).decode())
            else:
                content = zlib.decompressobj().decompress(content, budget)
        except (ValueError, zlib.error):
            if filters:
                return b""
            return raw
    return content


def _pdf_builtin(data):
    pieces, budget = [], MAX_UNZIPPED_BYTES
    for m in _STREAM.finditer(data):
        content = _decode_stream(data[max(0, m.start() - 300):m.start()], m.group(1), budget)
        budget -= len(content)
        if budget <= 0:
            break
        if b"BT" not in content:
            continue
        line = []
        for tok in _PDF_STR.findall(content):
            if tok.startswith(b"("):
                line.append(_pdf_unescape(tok))
            elif tok.startswith(b"<"):
                h = re.sub(rb"\s", b"", tok[1:-1])
                try:
                    s = bytes.fromhex(h.decode())
                    txt = s.decode("utf-16-be") if s[:2] == b"\xfe\xff" else s.decode("latin-1")
                    if txt.isprintable():
                        line.append(txt)
                except ValueError:
                    pass
            elif tok in (b"Tj", b"'", b'"'):
                line.append(" ")
            elif tok in (b"T*", b"Td", b"TD", b"Tm", b"ET"):
                pieces.append("".join(line))
                line = []
        if line:
            pieces.append("".join(line))
    text = "\n".join(p.strip() for p in pieces if p.strip())
    return text[:MAX_TEXT_CHARS]


def redacted_copy_name(path_or_name, data_key):
    base = os.path.basename(path_or_name) or "document"
    digest = hashlib.sha256(data_key.encode("utf-8", "replace")).hexdigest()[:8]
    return f"{base}.{digest}.redacted.txt"
