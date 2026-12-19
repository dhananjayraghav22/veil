"""Detection rules for veil.

Each rule finds one kind of sensitive value. A rule has:
  id         short name, used in placeholders (VEIL_<ID>_<hash>) and in reports
  category   "secret" or "pii"
  regex      compiled pattern
  group      which capture group holds the value (0 = whole match)
  validate   optional function(value) -> bool, to cut false positives

Rules earlier in the list win when two matches start at the same place
and have the same length. Longer matches always win over shorter ones.
"""

import math
import re

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

PLACEHOLDER_RE = re.compile(r"VEIL_[A-Z0-9_]+_[0-9a-f]{8}(?![0-9a-f])")

_DUMMY_RE = re.compile(
    r"^(x+|\*+|0+|\.+|-+|1234.*|your[_-]?.*|<.*>|\{\{.*\}\}|changeme|change_me|"
    r"password|passwd|secret|token|test|testing|dummy.*|fake.*|sample.*|"
    r"placeholder|redacted|null|none|undefined|true|false)$",
    re.IGNORECASE,
)


def entropy(s):
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_dummy(value):
    """Values that look like examples or docs, not real secrets."""
    v = value.strip()
    if "EXAMPLE" in v.upper():
        return True
    if PLACEHOLDER_RE.fullmatch(v):
        return True
    return bool(_DUMMY_RE.match(v))


def _not_reference(value):
    """Reject things like $TOKEN, ${TOKEN}, process.env.X, os.environ[...]."""
    v = value.strip()
    if v.startswith("$") or "${" in v or "process.env" in v or "os.environ" in v:
        return False
    if "getenv" in v.lower():
        return False
    return True


def _looks_like_code_identifier(v):
    # request.headers.get, self.token, config.secret_key
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", v):
        return True
    # words / identifiers with no digits, e.g. getToken, acquireTokenSilentAsync
    if re.fullmatch(r"[A-Za-z_]+", v):
        return True
    # snake/kebab identifiers: token_sha256_to_refresh, invalid-mailbox
    if re.fullmatch(r"[A-Za-z]+\d*(?:[-_][A-Za-z]+\d*)+", v):
        return True
    return False


_CODE_VALUE_RE = re.compile(
    r"^[A-Za-z_$][\w$]*(?:\?|\.|\|\||&&|\*|\+|\[)"   # A.apiKey, q?Y.x, a||b
    r"|^(?:this|self|that|props|state|config|env|ctx|req|res)\b"
    r"|^[=+>!]"
    r"|[(){}|]"
    r"|^https?://"
)

_KEY_NOISE_RE = re.compile(
    r"(?i)(?:type|types|url|uri|name|names|len|length|count|counts|id|ids|helper|file|"
    r"path|dir|endpoint|field|header|prefix|kind|mode|chars|limit|expires|expiry|ttl|"
    r"format|style|index|size|tokens|list|regex|pattern|label|policy|hint|min|max)$"
)


def looks_like_code_value(v):
    if _CODE_VALUE_RE.search(v):
        return True
    if _looks_like_code_identifier(v):
        return True
    return False


def generic_secret_ok(v):
    return (
        _not_reference(v)
        and not is_dummy(v)
        and not looks_like_code_value(v)
        and entropy(v) >= 3.0
    )


def generic_key_ok(m):
    """Reject keys like token_type, TOKEN_URL, inputTokens, apiKeyHelper."""
    return not _KEY_NOISE_RE.search(m.group(1))


def header_secret_ok(v):
    return simple_ok(v) and not looks_like_code_value(v)


def simple_ok(v):
    return _not_reference(v) and not is_dummy(v)


# Verhoeff checksum, used by Aadhaar numbers -------------------------------

_VD = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VP = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VINV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(digits):
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = _VD[c][_VP[i % 8][int(d)]]
    return c == 0


def verhoeff_check_digit(digits):
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = _VD[c][_VP[(i + 1) % 8][int(d)]]
    return str(_VINV[c])


def aadhaar_ok(v):
    digits = re.sub(r"\D", "", v)
    if len(digits) != 12 or len(set(digits)) == 1:
        return False
    return verhoeff_valid(digits)


def luhn_valid(digits):
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def card_ok(v):
    digits = re.sub(r"\D", "", v)
    if not 13 <= len(digits) <= 19:
        return False
    if digits[0] not in "234568":  # Amex, Visa, Mastercard, Discover/RuPay
        return False
    if len(set(digits)) <= 2:
        return False
    return luhn_valid(digits)


EMAIL_ALLOW_DOMAINS = {
    "example.com", "example.org", "example.net", "test.com", "localhost",
    "users.noreply.github.com", "noreply.github.com",
}
EMAIL_ALLOW_LOCAL = {"git", "noreply", "no-reply"}


def email_ok(v):
    local, _, domain = v.rpartition("@")
    domain = domain.lower()
    if local.lower() in EMAIL_ALLOW_LOCAL:
        return False
    if domain in EMAIL_ALLOW_DOMAINS or domain.endswith(".example.com"):
        return False
    # file names like icon@2x.png
    if re.search(r"\.(png|jpe?g|gif|svg|webp)$", domain):
        return False
    return True


# --------------------------------------------------------------------------
# Rule table
# --------------------------------------------------------------------------

UPI_HANDLES = [
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm",
    "upi", "apl", "yapl", "ptyes", "ptaxis", "pthdfc", "ptsbi", "axisbank",
    "hdfcbank", "icici", "sbi", "kotak", "yesbank", "idfcbank", "idfcfirst",
    "fbl", "federal", "jupiteraxis", "slc", "freecharge", "airtel",
    "abfspay", "waicici", "wahdfcbank", "waaxis", "wasbi", "timecosmos",
    "naviaxis", "superyes", "tapicici", "pingpay", "indus", "rbl", "pnb",
    "boi", "barodampay", "cnrb", "unionbank", "aubank", "dbs", "jio",
]

# --------------------------------------------------------------------------
# Global identity / financial number checks
# --------------------------------------------------------------------------


def _digits(v):
    return re.sub(r"\D", "", v)


def ssn_ok(v):
    d = _digits(v)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if area in ("000", "666") or area[0] == "9" or group == "00" or serial == "0000":
        return False
    return d not in ("078051120", "219099999", "123456789")  # famous fake/sample SSNs


def itin_ok(v):
    d = _digits(v)
    if len(d) != 9 or d[0] != "9":
        return False
    g = int(d[3:5])
    return 50 <= g <= 65 or 70 <= g <= 88 or 90 <= g <= 92 or 94 <= g <= 99


def iban_ok(v):
    s = re.sub(r"\s", "", v).upper()
    if not 15 <= len(s) <= 34:
        return False
    moved = s[4:] + s[:4]
    num = "".join(str(int(ch, 36)) for ch in moved)
    return int(num) % 97 == 1


def nino_ok(v):
    s = re.sub(r"\s", "", v).upper()
    if s[0] in "DFIQUV" or s[1] in "DFIOQUV":
        return False
    return s[:2] not in ("BG", "GB", "KN", "NK", "NT", "TN", "ZZ")


def nhs_ok(v):
    d = _digits(v)
    if len(d) != 10 or len(set(d)) == 1:
        return False
    total = sum(int(d[i]) * (10 - i) for i in range(9))
    check = 11 - total % 11
    check = 0 if check == 11 else check
    return check != 10 and check == int(d[9])


def sin_ok(v):
    d = _digits(v)
    return len(d) == 9 and d[0] not in "08" and luhn_valid(d)


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def dni_ok(v):
    s = re.sub(r"[\s\-]", "", v).upper()
    return len(s) == 9 and s[:8].isdigit() and _DNI_LETTERS[int(s[:8]) % 23] == s[8]


def nie_ok(v):
    s = re.sub(r"[\s\-]", "", v).upper()
    if len(s) != 9:
        return False
    num = "XYZ".index(s[0]).__str__() + s[1:8]
    return num.isdigit() and _DNI_LETTERS[int(num) % 23] == s[8]


def cpf_ok(v):
    d = _digits(v)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    for n in (9, 10):
        s = sum(int(d[i]) * (n + 1 - i) for i in range(n))
        c = (s * 10) % 11 % 10
        if c != int(d[n]):
            return False
    return True


def nric_ok(v):
    s = v.upper()
    w = [2, 7, 6, 5, 4, 3, 2]
    total = sum(int(s[i + 1]) * w[i] for i in range(7))
    if s[0] in "TG":
        total += 4
    elif s[0] == "M":
        total += 3
    if s[0] in "ST":
        table = "JZIHGFEDCBA"
    elif s[0] in "FG":
        table = "XWUTRQPNMLK"
    else:  # M
        table = "KLJNPQRTUWX"
        return table[10 - (total % 11)] == s[8] if (10 - total % 11) < 11 else False
    return table[total % 11] == s[8]


def aba_ok(v):
    d = _digits(v)
    if len(d) != 9:
        return False
    w = [3, 7, 1] * 3
    return sum(int(d[i]) * w[i] for i in range(9)) % 10 == 0


def has_digit(v):
    return any(c.isdigit() for c in v) and not is_dummy(v)


def account_ok(v):
    d = _digits(v)
    return 8 <= len(d) <= 18 and len(set(d)) > 2



def _r(pattern, flags=0):
    return re.compile(pattern, flags)


RULES = [
    # ---- secrets: exact, well-known formats --------------------------------
    dict(id="private-key", category="secret", group=0,
         regex=_r(r"-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----")),
    dict(id="anthropic-key", category="secret",
         regex=_r(r"\b(sk-ant-[A-Za-z0-9]{2,10}-[A-Za-z0-9_\-]{40,})")),
    dict(id="openai-key", category="secret",
         regex=_r(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,})(?![A-Za-z0-9_\-])")),
    dict(id="aws-access-key-id", category="secret",
         regex=_r(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b")),
    dict(id="aws-secret-key", category="secret",
         regex=_r(r"(?i)aws.{0,25}?(?:secret|private).{0,25}?[\"'=:\s]+([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")),
    dict(id="github-token", category="secret",
         regex=_r(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")),
    dict(id="github-fine-grained-pat", category="secret",
         regex=_r(r"\b(github_pat_[A-Za-z0-9_]{50,255})\b")),
    dict(id="gitlab-token", category="secret",
         regex=_r(r"\b(glpat-[A-Za-z0-9_\-]{20,})")),
    dict(id="slack-token", category="secret",
         regex=_r(r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})")),
    dict(id="slack-webhook", category="secret", group=0,
         regex=_r(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    dict(id="stripe-key", category="secret",
         regex=_r(r"\b((?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,})\b")),
    dict(id="razorpay-key", category="secret",
         regex=_r(r"\b(rzp_(?:live|test)_[A-Za-z0-9]{10,})\b")),
    dict(id="google-api-key", category="secret",
         regex=_r(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])")),
    dict(id="google-oauth-secret", category="secret",
         regex=_r(r"\b(GOCSPX-[A-Za-z0-9_\-]{20,})")),
    dict(id="sendgrid-key", category="secret",
         regex=_r(r"\b(SG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{30,50})")),
    dict(id="twilio-key", category="secret",
         regex=_r(r"\b(SK[0-9a-f]{32})\b")),
    dict(id="npm-token", category="secret",
         regex=_r(r"\b(npm_[A-Za-z0-9]{36})\b")),
    dict(id="jwt", category="secret",
         regex=_r(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})")),

    # ---- secrets: found by context -----------------------------------------
    dict(id="db-password", category="secret", validate=simple_ok,
         regex=_r(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)://[^:@\s/]+:([^@\s/]+)@")),
    dict(id="bearer-token", category="secret", validate=simple_ok,
         regex=_r(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{16,}=*)")),
    dict(id="basic-auth", category="secret", validate=simple_ok,
         regex=_r(r"(?i)authorization[\"']?\s*[:=]\s*[\"']?basic\s+([A-Za-z0-9+/]{8,}={0,2})")),
    dict(id="curl-user-password", category="secret", validate=simple_ok,
         regex=_r(r"(?:\s-u\s*|--user[\s=]+)[\"']?[\w.@%+\-]+:([^\s\"']+)")),
    dict(id="url-secret-param", category="secret", validate=simple_ok,
         regex=_r(r"(?i)[?&](?:access_token|refresh_token|id_token|token|api_key|apikey|key|secret|password|sig|signature|client_secret|auth)=([^&\s\"'#]{8,})")),
    dict(id="header-secret", category="secret", validate=header_secret_ok,
         regex=_r(r"(?i)\b(?:x-api-key|x-auth-token|x-access-token|api-key|apikey|x-client-secret)[\"']?\s*:\s*[\"']?([^\s\"',;]{8,})")),
    dict(id="generic-secret", category="secret", group=2,
         validate=generic_secret_ok, validate_match=generic_key_ok,
         regex=_r(r"(?i)([\w\-]*(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|pwd|access[_-]?key|client[_-]?secret|auth[_-]?key|private[_-]?key)[\w\-]*)[\"']?\s*[:=]\s*[\"']?([^\s\"'`,;&<>(){}\[\]]{8,})")),

    # ---- Indian personal data ----------------------------------------------
    dict(id="gstin", category="pii",
         regex=_r(r"\b(\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b")),
    dict(id="pan", category="pii",
         regex=_r(r"\b([A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z])\b")),
    dict(id="aadhaar", category="pii", validate=aadhaar_ok,
         regex=_r(r"(?<![\w.\-])([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})(?![\w\-])")),
    dict(id="card-number", category="pii", validate=card_ok,
         regex=_r(r"(?<![\w.\-])((?:\d[ \-]?){12,18}\d)(?![\w\-])")),
    dict(id="in-phone", category="pii",
         regex=_r(r"(?<![\w.])((?:\+91[\s\-]?|0091[\s\-]?|91[\s\-]?|0)?[6-9]\d{4}[\s\-]?\d{5})(?!\w)")),
    dict(id="upi-id", category="pii",
         regex=_r(r"\b([A-Za-z0-9._\-]{2,64}@(?:" + "|".join(UPI_HANDLES) + r"))\b", re.IGNORECASE)),
    dict(id="email", category="pii", validate=email_ok,
         regex=_r(r"(?:(?<=mailto:)|(?<![:/]))\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")),

    # ---- personal data, other countries (checksums keep false positives low) ---
    dict(id="us-ssn", category="pii", region="us", validate=ssn_ok,
         regex=_r(r"(?<![\w\-])(\d{3}-\d{2}-\d{4})(?![\w\-])")),
    dict(id="us-ssn", category="pii", region="us", validate=ssn_ok,
         regex=_r(r"(?i)\b(?:ssn|social\s+security(?:\s+(?:number|no\.?|#))?)\s*[:#\-]?\s*(\d{3}[\s\-]?\d{2}[\s\-]?\d{4})(?!\d)")),
    dict(id="us-itin", category="pii", region="us", validate=itin_ok,
         regex=_r(r"(?<![\w\-])(9\d{2}-\d{2}-\d{4})(?![\w\-])")),
    dict(id="us-routing-number", category="pii", region="us", validate=aba_ok,
         regex=_r(r"(?i)\b(?:routing|aba|rtn)\s*(?:no\.?|number|#)?\s*[:#\-]?\s*(\d{9})(?!\d)")),
    dict(id="iban", category="pii", region="global", validate=iban_ok,
         regex=_r(r"\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?)\b")),
    dict(id="uk-nino", category="pii", region="uk", validate=nino_ok,
         regex=_r(r"\b([A-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D])\b")),
    dict(id="uk-nhs-number", category="pii", region="uk", validate=nhs_ok,
         regex=_r(r"(?i)\bnhs\s*(?:no\.?|number|#)?\s*[:#\-]?\s*(\d{3}\s?\d{3}\s?\d{4})(?!\d)")),
    dict(id="ca-sin", category="pii", region="ca", validate=sin_ok,
         regex=_r(r"(?<![\w\-])(\d{3}[\s\-]\d{3}[\s\-]\d{3})(?![\w\-])")),
    dict(id="es-dni", category="pii", region="es", validate=dni_ok,
         regex=_r(r"\b(\d{8}-?[A-Z])\b")),
    dict(id="es-nie", category="pii", region="es", validate=nie_ok,
         regex=_r(r"\b([XYZ]-?\d{7}-?[A-Z])\b")),
    dict(id="br-cpf", category="pii", region="br", validate=cpf_ok,
         regex=_r(r"(?<![\d.])(\d{3}\.\d{3}\.\d{3}-\d{2})(?![\d])")),
    dict(id="sg-nric", category="pii", region="sg", validate=nric_ok,
         regex=_r(r"\b([STFGM]\d{7}[A-Z])\b")),
    # found by the label in front of them (passports, bank accounts, other IDs, birth dates)
    dict(id="passport-number", category="pii", region="global", validate=has_digit,
         regex=_r(r"(?i)\bpassport\s*(?:no\.?|number|num|#)?\s*[:#\-]?\s*([A-Z0-9]{6,9})\b")),
    dict(id="bank-account", category="pii", region="global", validate=account_ok,
         regex=_r(r"(?i)\b(?:a/c|acct|account|bank\s+account)\s*(?:no\.?|number|num|#)?\s*[:#\-]?\s*(\d[\d \-]{6,22}\d)(?!\d)")),
    dict(id="national-id", category="pii", region="global", validate=has_digit,
         regex=_r(r"(?i)\b(?:voter\s*id|epic\s*no|driving\s*licen[cs]e|driver'?s?\s*licen[cs]e|dl\s*no|national\s*id|tax\s*id|tin|ein|nif|nie|ssn|sin|tfn|medicare)\s*(?:no\.?|number|num|#)?\s*[:#\-]\s*([A-Z0-9][A-Z0-9 \-/]{4,22}[A-Z0-9])\b")),
    dict(id="date-of-birth", category="pii", region="global",
         regex=_r(r"(?i)\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|birth\s*date)\s*[:#\-]?\s*(\d{1,4}[/\-.]\d{1,2}[/\-.]\d{1,4}|\d{1,2}\s+[A-Za-z]{3,9},?\s+\d{4}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4})")),
]

for _rule in RULES:
    _rule.setdefault("group", 1)
    _rule.setdefault("validate", None)
    _rule.setdefault("validate_match", None)
    _rule.setdefault("region", "in" if _rule["id"] in ("gstin", "pan", "aadhaar", "in-phone", "upi-id") else "global")
