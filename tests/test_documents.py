"""Documents (PDF, Word, Excel, PowerPoint, OpenDocument, RTF) and the global PII rules."""

import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import proxy  # noqa: E402
from veil_core import documents, engine, policy, rules  # noqa: E402

VEIL = os.path.join(ROOT, "veil.py")
SSN = "536-90-4399"
IBAN = "GB82 WEST 1234 5698 7654 32"
PAN = "ABCPE1234F"
AADHAAR = "23456789012" + rules.verhoeff_check_digit("23456789012")


# ---- fixture builders -------------------------------------------------------

def make_pdf(lines, compress=True):
    ops = [b"BT /F1 12 Tf 72 720 Td"]
    for ln in lines:
        if isinstance(ln, list):  # TJ array with kerning
            parts = b" -120 ".join(b"(" + p.encode() + b")" for p in ln)
            ops.append(b"[" + parts + b"] TJ T*")
        else:
            esc = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            ops.append(b"(" + esc.encode() + b") Tj T*")
    ops.append(b"ET")
    content = b"\n".join(ops)
    stream = zlib.compress(content) if compress else content
    filt = b"/Filter/FlateDecode" if compress else b""
    return (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/Contents 4 0 R>>endobj\n"
            b"4 0 obj<</Length " + str(len(stream)).encode() + filt + b">>stream\n" + stream +
            b"\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n")


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def make_docx(paragraphs, header=""):
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    files = {"[Content_Types].xml": "<Types/>",
             "word/document.xml": f'<w:document xmlns:w="w"><w:body>{body}</w:body></w:document>'}
    if header:
        files["word/header1.xml"] = f'<w:hdr xmlns:w="w"><w:p><w:r><w:t>{header}</w:t></w:r></w:p></w:hdr>'
    return _zip(files)


def make_xlsx(rows):
    shared, sheet_rows = [], []
    for r_i, row in enumerate(rows, 1):
        cells = []
        for c_i, v in enumerate(row):
            ref = f"{chr(65 + c_i)}{r_i}"
            if isinstance(v, (int, float)):
                cells.append(f'<c r="{ref}"><v>{v}</v></c>')
            else:
                shared.append(v)
                cells.append(f'<c r="{ref}" t="s"><v>{len(shared) - 1}</v></c>')
        sheet_rows.append(f'<row r="{r_i}">{"".join(cells)}</row>')
    sst = "".join(f"<si><t>{s}</t></si>" for s in shared)
    return _zip({"[Content_Types].xml": "<Types/>", "xl/workbook.xml": "<workbook/>",
                 "xl/sharedStrings.xml": f"<sst>{sst}</sst>",
                 "xl/worksheets/sheet1.xml": f"<worksheet><sheetData>{''.join(sheet_rows)}</sheetData></worksheet>"})


def make_pptx(texts):
    return _zip({"[Content_Types].xml": "<Types/>", "ppt/presentation.xml": "<p/>",
                 "ppt/slides/slide1.xml": "<p:sld>" + "".join(f"<a:p><a:r><a:t>{t}</a:t></a:r></a:p>" for t in texts) + "</p:sld>"})


def make_odt(paragraphs):
    return _zip({"mimetype": "application/vnd.oasis.opendocument.text",
                 "content.xml": "<office:document-content>" + "".join(
                     f"<text:p>{p}</text:p>" for p in paragraphs) + "</office:document-content>"})


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        os.environ["VEIL_HOME"] = os.path.join(self.dir, "veilhome")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, data):
        p = os.path.join(self.dir, name)
        with open(p, "wb" if isinstance(data, bytes) else "w") as f:
            f.write(data)
        return p

    def ids(self, text):
        return [f[2] for f in engine.Redactor().scan(text)]

    def hook(self, agent, event, payload):
        e = dict(os.environ, PATH="/usr/bin:/bin")
        p = subprocess.run([sys.executable, VEIL, "hook", agent, event], input=json.dumps(payload),
                           capture_output=True, text=True, env=e, timeout=30)
        self.assertNotIn("veil error", p.stderr)
        return (json.loads(p.stdout) if p.stdout.strip() else None), p.returncode, p.stderr


class GlobalRuleTests(Base):
    def test_detected(self):
        cases = {
            f"SSN {SSN}": "us-ssn", "social security number: 536904399": "us-ssn",
            "ITIN 912-70-1234": "us-itin", "routing number 021000021": "us-routing-number",
            f"IBAN {IBAN}": "iban", "DE89370400440532013000": "iban",
            "NINO AB 12 34 56 C": "uk-nino", "NHS number 943 476 5919": "uk-nhs-number",
            "SIN 130 692 544": "ca-sin", "DNI 87654321X": "es-dni", "NIE X1234567L": "es-nie",
            "CPF 529.982.247-25": "br-cpf", "NRIC S1234567D": "sg-nric",
            "Passport No: K4829175": "passport-number", "Account No: 50100284736215": "bank-account",
            "Driving Licence No: DL-0420110149646": "national-id", "DOB: 12/03/1990": "date-of-birth",
            "Date of Birth: 3 March 1990": "date-of-birth",
        }
        for text, rid in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.ids(text), [rid])

    def test_checksums_reject_lookalikes(self):
        for text in ["SSN 000-12-3456", "SSN 666-12-3456", "GB82 WEST 1234 5698 7654 33",
                     "NHS number 943 476 5918", "DNI 87654321A", "CPF 529.982.247-26",
                     "NRIC S1234567A", "routing number 021000022", "build 123-45-678"]:
            with self.subTest(text=text):
                self.assertEqual(self.ids(text), [])

    def test_no_noise_in_ordinary_text(self):
        for text in ["version 2.3.4", "call 555-123-4567", "invoice 2024-01-15", "ticket ABC-1234",
                     "commit 4f9a8b7c", "the account was created", "passport photo size"]:
            with self.subTest(text=text):
                self.assertEqual(self.ids(text), [])


class ExtractionTests(Base):
    def test_pdf_builtin(self):
        data = make_pdf(["Customer: Riya Shah", f"SSN: {SSN}", ["IBAN: GB82 WEST", " 1234 5698 7654 32"],
                         "note (with parens)"])
        ex = documents.extract_bytes(data, "x.pdf")
        self.assertTrue(ex.ok)
        self.assertIn(SSN, ex.text)
        self.assertIn(IBAN, ex.text)
        self.assertIn("(with parens)", ex.text)
        self.assertEqual(ex.kind, "pdf")

    def test_uncompressed_pdf(self):
        self.assertIn(PAN, documents.extract_bytes(make_pdf([f"PAN {PAN}"], compress=False)).text)

    def test_office_formats(self):
        docx = documents.extract_bytes(make_docx([f"PAN: {PAN}", "Thanks"], header=f"SSN {SSN}"))
        self.assertIn(PAN, docx.text)
        self.assertIn(SSN, docx.text)
        xlsx = documents.extract_bytes(make_xlsx([["Name", "Aadhaar"], ["Riya", int(AADHAAR)]]))
        self.assertIn(AADHAAR, xlsx.text)
        self.assertIn("Riya\t" + AADHAAR, xlsx.text)
        self.assertIn(SSN, documents.extract_bytes(make_pptx([f"SSN {SSN}"])).text)
        self.assertIn(IBAN, documents.extract_bytes(make_odt([f"IBAN {IBAN}"])).text)
        self.assertIn(SSN, documents.extract_bytes(b"{\\rtf1\\ansi SSN " + SSN.encode() + b"\\par}").text)

    def test_xml_entities_decoded_not_expanded(self):
        ex = documents.extract_bytes(make_docx(["A &amp; B &lt;ok&gt;"]))
        self.assertIn("A & B <ok>", ex.text)

    def test_zip_bomb_refused(self):
        bomb = _zip({"[Content_Types].xml": "<Types/>", "word/document.xml": "A" * (101 * 1024 * 1024)})
        ex = documents.extract_bytes(bomb)
        self.assertFalse(ex.ok)
        self.assertIn("100 MB", ex.error)

    def test_broken_file_does_not_crash(self):
        ex = documents.extract_bytes(b"PK\x03\x04garbage", "x.docx")
        self.assertFalse(ex.ok)

    def test_images_not_handled(self):
        self.assertEqual(documents.sniff(b"\x89PNG\r\n\x1a\nxxxx"), "image")


class FileCheckTests(Base):
    def test_redacted_copy(self):
        p = self.write("customers.xlsx", make_xlsx([["SSN", SSN], ["Aadhaar", int(AADHAAR)]]))
        fc = policy.check_file(p)
        self.assertTrue(fc.blocked)
        self.assertEqual(fc.count, 2)
        self.assertEqual(sorted(fc.kinds), ["aadhaar", "us-ssn"])
        copy = open(fc.copy).read()
        self.assertNotIn(SSN, copy)
        self.assertNotIn(AADHAAR, copy)
        self.assertIn("VEIL_US_SSN_", copy)
        self.assertEqual(os.stat(fc.copy).st_mode & 0o777, 0o600)

    def test_clean_document(self):
        p = self.write("notes.docx", make_docx(["Meeting at 5pm"]))
        self.assertFalse(policy.check_file(p).blocked)

    def test_unreadable_document_policy(self):
        p = self.write("scan.pdf", b"%PDF-1.4\n% scanned image only\n%%EOF")
        self.assertFalse(policy.check_file(p).blocked)
        os.makedirs(os.environ["VEIL_HOME"], exist_ok=True)
        with open(engine.data_path("config.json"), "w") as f:
            json.dump({"unreadable_documents": "block"}, f)
        fc = policy.check_file(p)
        self.assertTrue(fc.blocked)
        self.assertIn("couldn't read", fc.note())

    def test_referenced_files(self):
        a = self.write("report.pdf", make_pdf(["x"]))
        b = self.write("my data.docx", make_docx(["x"]))
        c = self.write("data.csv", "a,b\n")
        text = f'summarise @report.pdf and "{b}" plus data.csv, ignore missing.pdf'
        self.assertEqual(policy.referenced_files(text, self.dir), [a, b, c])


class AdapterDocumentTests(Base):
    def setUp(self):
        super().setUp()
        self.pii_pdf = self.write("kyc.pdf", make_pdf(["Name: Riya Shah", f"SSN: {SSN}", f"PAN: {PAN}"]))
        self.clean_pdf = self.write("menu.pdf", make_pdf(["Lunch at 1pm"]))
        self.pii_docx = self.write("account.docx", make_docx([f"IBAN {IBAN}"]))

    def test_claude_prompt_with_mentioned_document(self):
        out, _, _ = self.hook("claude", "prompt", {"prompt": "summarise @kyc.pdf", "cwd": self.dir})
        self.assertEqual(out["decision"], "block")
        self.assertIn("kyc.pdf contains 2 sensitive value(s)", out["reason"])
        self.assertIn(".redacted.txt", out["reason"])
        self.assertNotIn(SSN, out["reason"])
        out, _, _ = self.hook("claude", "prompt", {"prompt": "summarise @menu.pdf", "cwd": self.dir})
        self.assertIsNone(out)

    def test_claude_read_document_denied_with_copy(self):
        out, _, _ = self.hook("claude", "pre-tool", {"tool_name": "Read", "tool_input": {"file_path": self.pii_pdf}})
        h = out["hookSpecificOutput"]
        self.assertEqual(h["permissionDecision"], "deny")
        copy = h["permissionDecisionReason"].split("copy is at ")[1].split(":")[0]
        self.assertNotIn(SSN, open(copy).read())
        out, _, _ = self.hook("claude", "pre-tool", {"tool_name": "Read", "tool_input": {"file_path": self.clean_pdf}})
        self.assertIsNone(out)

    def test_claude_read_text_file_left_to_output_redaction(self):
        p = self.write("notes.txt", f"SSN {SSN}")
        out, _, _ = self.hook("claude", "pre-tool", {"tool_name": "Read", "tool_input": {"file_path": p}})
        self.assertIsNone(out)

    def test_codex_prompt(self):
        out, _, _ = self.hook("codex", "prompt", {"prompt": "read account.docx", "cwd": self.dir})
        self.assertEqual(out["decision"], "block")

    def test_gemini_read_many_files(self):
        out, _, _ = self.hook("gemini", "pre-tool", {"tool_name": "read_many_files", "cwd": self.dir,
                                                     "tool_input": {"paths": ["menu.pdf", "kyc.pdf"]}})
        self.assertEqual(out["decision"], "deny")
        self.assertIn("kyc.pdf", out["reason"])

    def test_copilot_view(self):
        out, _, _ = self.hook("copilot", "pre-tool", {"toolName": "view",
                                                      "toolArgs": json.dumps({"path": self.pii_docx})})
        self.assertEqual(out["permissionDecision"], "deny")

    def test_cursor_attachment(self):
        out, _, _ = self.hook("cursor", "prompt", {"prompt": "check this", "attachments": [
            {"type": "file", "file_path": self.pii_pdf}]})
        self.assertIs(out["continue"], False)
        self.assertIn("kyc.pdf", out["user_message"])
        out, _, _ = self.hook("cursor", "read-file", {"file_path": self.pii_docx, "content": "binary?"})
        self.assertEqual(out["permission"], "deny")

    def test_windsurf_and_cline(self):
        _, code, err = self.hook("windsurf", "read-file", {"tool_info": {"file_path": self.pii_pdf}})
        self.assertEqual(code, 2)
        self.assertIn("redacted text copy", err)
        out, _, _ = self.hook("cline", "pre-tool", {"workspaceRoots": [self.dir], "preToolUse": {
            "toolName": "read_file", "parameters": {"path": "account.docx"}}})
        self.assertIs(out["cancel"], True)

    def test_shell_reading_document(self):
        out, _, _ = self.hook("cursor", "shell", {"command": "pdftotext kyc.pdf -", "cwd": self.dir})
        self.assertEqual(out["permission"], "allow")  # not a known reader command: output can't be checked
        out, _, _ = self.hook("cursor", "shell", {"command": "cat account.docx", "cwd": self.dir})
        self.assertEqual(out["permission"], "deny")


class ProxyDocumentTests(Base):
    def red(self):
        return engine.Redactor()

    def test_anthropic_pdf_replaced_with_redacted_text(self):
        pdf = base64.b64encode(make_pdf([f"SSN: {SSN}", "Plan: Gold"])).decode()
        req = {"messages": [{"role": "user", "content": [
            {"type": "document", "title": "kyc.pdf", "cache_control": {"type": "ephemeral"},
             "source": {"type": "base64", "media_type": "application/pdf", "data": pdf}},
            {"type": "text", "text": "summarise"}]}]}
        new, n = proxy.redact_request(req, self.red(), "t", {})
        block = new["messages"][0]["content"][0]
        self.assertEqual(n, 1)
        self.assertEqual(block["type"], "text")
        self.assertIn("Plan: Gold", block["text"])
        self.assertNotIn(SSN, block["text"])
        self.assertEqual(block["cache_control"], {"type": "ephemeral"})

    def test_clean_document_untouched(self):
        pdf = base64.b64encode(make_pdf(["Plan: Gold"])).decode()
        doc = {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": pdf}}
        new, n = proxy.redact_request({"messages": [{"role": "user", "content": [doc]}]}, self.red(), "t", {})
        self.assertEqual(n, 0)
        self.assertEqual(new["messages"][0]["content"][0], doc)

    def test_openai_and_gemini_shapes(self):
        docx = base64.b64encode(make_docx([f"IBAN {IBAN}"])).decode()
        url = "data:application/vnd.openxmlformats-officedocument.wordprocessingml.document;base64," + docx
        chat = {"messages": [{"role": "user", "content": [{"type": "file", "file": {"filename": "a.docx", "file_data": url}}]}]}
        new, _ = proxy.redact_request(chat, self.red(), "t", {})
        self.assertEqual(new["messages"][0]["content"][0]["type"], "text")
        resp = {"input": [{"role": "user", "content": [{"type": "input_file", "filename": "a.docx", "file_data": url}]}]}
        new, _ = proxy.redact_request(resp, self.red(), "t", {})
        self.assertEqual(new["input"][0]["content"][0]["type"], "input_text")
        gem = {"contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": "application/pdf",
               "data": base64.b64encode(make_pdf([f"SSN {SSN}"])).decode()}}]}]}
        new, _ = proxy.redact_request(gem, self.red(), "t", {})
        self.assertNotIn(SSN, new["contents"][0]["parts"][0]["text"])

    def test_images_pass_through(self):
        img = {"inlineData": {"mimeType": "image/png", "data": "iVBORw0KGgo="}}
        new, n = proxy.redact_request({"contents": [{"parts": [img]}]}, self.red(), "t", {})
        self.assertEqual(n, 0)
        self.assertEqual(new["contents"][0]["parts"][0], img)

    def test_block_mode(self):
        pdf = base64.b64encode(make_pdf([f"SSN: {SSN}"])).decode()
        doc = {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": pdf}}
        with self.assertRaises(proxy.DocumentBlocked):
            proxy.redact_request({"messages": [{"content": [doc]}]}, self.red(), "t",
                                 {"proxy_document_mode": "block"})


if __name__ == "__main__":
    unittest.main()
