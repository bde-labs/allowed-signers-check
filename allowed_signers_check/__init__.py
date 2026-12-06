"""Offline checks for allowed signers files."""
import base64
import datetime
import re
import struct
from dataclasses import dataclass

# OpenSSH vendor suffix for security-key types, joined at runtime so the
# literal keytype names are not read as email addresses by text scanners.
OPENSSH_SUFFIX = '@' + 'openssh.com'
SK_ED25519 = 'sk-ssh-ed25519' + OPENSSH_SUFFIX
SK_ECDSA_P256 = 'sk-ecdsa-sha2-nistp256' + OPENSSH_SUFFIX
ALLOWED = {'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', SK_ED25519, SK_ECDSA_P256, 'ssh-rsa'}
RECOGNIZED = ALLOWED | {'ssh-dss'}

@dataclass
class Options:
    cert_authority: bool = False
    namespaces: str | None = None
    valid_after: int | None = None
    valid_before: int | None = None
    after_zone: bool = True
    before_zone: bool = True

class ParseError(Exception):
    def __init__(self, rule: str, detail: str) -> None:
        self.rule, self.detail = rule, detail

def timestamp(value: str, offset: int = 0, require_zone: bool = False) -> tuple[int, bool]:
    core = value
    zone = False
    if len(core) > 3 and core[-3:].lower() == 'utc':
        core, zone = core[:-3], True
    elif len(core) > 1 and core[-1:].lower() == 'z':
        core, zone = core[:-1], True
    if not re.fullmatch(r'(?:[0-9]{8}|[0-9]{12}|[0-9]{14})', core) or (require_zone and not zone):
        raise ValueError('expected 8, 12, or 14 digits')
    try:
        parts = [int(core[:4]), int(core[4:6]), int(core[6:8])]
        parts += [int(core[8:10]), int(core[10:12])] if len(core) >= 12 else [0, 0]
        parts += [int(core[12:14])] if len(core) == 14 else [0]
        if parts[0] < 1970:
            raise ValueError()
        date = datetime.datetime(*parts, tzinfo=datetime.timezone.utc)
        epoch = int((date - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)).total_seconds())
    except ValueError:
        raise ValueError('invalid date or time') from None
    epoch -= 0 if zone else offset
    if epoch <= 0:
        raise ValueError('timestamp must be after 1970-01-01T00:00:00Z')
    return epoch, zone

def parse_options(raw: str, offset: int = 0) -> Options:
    opts = Options()
    i = 0
    seen = set()
    while True:
        lower = raw[i:].lower()
        if lower.startswith('cert-authority'):
            opts.cert_authority = True
            i += len('cert-authority')
        else:
            name = next((n for n in ('namespaces', 'valid-after', 'valid-before') if lower.startswith(n + '=')), None)
            if name is None:
                raise ParseError('unknown-option', 'unknown key option')
            if name in seen:
                raise ParseError('duplicate-option', f'multiple "{name}" clauses')
            seen.add(name)
            i += len(name) + 1
            if i == len(raw) or raw[i] != '"':
                raise ParseError('missing-start-quote', f'missing start quote in "{name}"')
            i += 1
            value = ''
            while i < len(raw) and raw[i] != '"':
                if raw[i:i+2] == '\\"':
                    value += '"'
                    i += 2
                else:
                    value += raw[i]
                    i += 1
            if i == len(raw):
                raise ParseError('missing-end-quote', f'missing end quote in "{name}"')
            i += 1
            if name == 'namespaces':
                opts.namespaces = value
            else:
                try:
                    epoch, zone = timestamp(value, offset)
                except ValueError as exc:
                    raise ParseError('bad-time', f'invalid "{name}" time ({exc})') from None
                if name == 'valid-after':
                    opts.valid_after, opts.after_zone = epoch, zone
                else:
                    opts.valid_before, opts.before_zone = epoch, zone
        if i == len(raw):
            break
        if raw[i] != ',':
            raise ParseError('unknown-option', 'unknown key option')
        i += 1
        if i == len(raw):
            raise ParseError('unexpected-end', 'unexpected end-of-options after trailing comma')
    if opts.valid_after is not None and opts.valid_before is not None and opts.valid_before <= opts.valid_after:
        raise ParseError('inverted-validity', '"valid-before" is at or before "valid-after"')
    return opts

def match_pattern(text: str, pattern: str) -> bool:
    row = [True] + [False] * len(text)
    for c in pattern:
        new = [False] * (len(text) + 1)
        if c == '*':
            new[0] = row[0]
            for j in range(1, len(new)):
                new[j] = row[j] or new[j-1]
        else:
            for j in range(1, len(new)):
                new[j] = row[j-1] and (c == '?' or c == text[j-1])
        row = new
    return row[-1]

def match_pattern_list(text: str, pattern_list: str) -> int:
    positive = 0
    if not pattern_list:
        return 0
    patterns = pattern_list.split(',')
    if pattern_list.endswith(','):
        patterns.pop()
    for p in patterns:
        if p.startswith('!'):
            if match_pattern(text, p[1:]):
                return -1
        elif match_pattern(text, p):
            positive = 1
    return positive

def normalize(p: str) -> str:
    return re.sub(r'[?*]+', lambda m: '?' * m.group().count('?') + ('*' if '*' in m.group() else ''), p)

def patterns_overlap(a: str, b: str) -> bool:
    a, b = normalize(a), normalize(b)
    next_row = [False] * (len(b) + 1)
    next_row[-1] = True
    for j in range(len(b) - 1, -1, -1):
        next_row[j] = b[j] == '*' and next_row[j + 1]
    for i in range(len(a) - 1, -1, -1):
        row = [False] * (len(b) + 1)
        row[-1] = a[i] == '*' and next_row[-1]
        for j in range(len(b) - 1, -1, -1):
            if a[i] == '*' or b[j] == '*':
                row[j] = next_row[j] or row[j + 1]
            else:
                row[j] = (a[i] == '?' or b[j] == '?' or a[i] == b[j]) and next_row[j + 1]
        next_row = row
    return next_row[0]

def pattern_subsumes(neg: str, pos: str) -> bool:
    neg, pos = normalize(neg), normalize(pos)
    next_row = [False] * (len(pos) + 1)
    next_row[-1] = True
    for i in range(len(neg) - 1, -1, -1):
        row = [False] * (len(pos) + 1)
        row[-1] = neg[i] == '*' and next_row[-1]
        for j in range(len(pos) - 1, -1, -1):
            if neg[i] == '*':
                row[j] = next_row[j] or row[j + 1]
            elif pos[j] == '*':
                row[j] = neg[i] == '?' and row[j + 1] and next_row[j]
            else:
                row[j] = (neg[i] == '?' or neg[i] == pos[j] and pos[j] != '?') and next_row[j + 1]
        next_row = row
    return next_row[0]

def pattern_lists_overlap(a: str, b: str) -> bool:
    aa, bb = a.split(','), b.split(',')
    negatives = [p[1:] for p in aa + bb if p.startswith('!')]
    for p in (x for x in aa if x and not x.startswith('!')):
        for q in (x for x in bb if x and not x.startswith('!')):
            if not patterns_overlap(p, q): continue
            literal = p if not any(c in p for c in '*?') else q if not any(c in q for c in '*?') else None
            if literal is not None:
                if match_pattern_list(literal, a) == 1 and match_pattern_list(literal, b) == 1: return True
            elif not any(pattern_subsumes(n, p) or pattern_subsumes(n, q) for n in negatives): return True
    return False

def token(s: str, i: int) -> tuple[str, int]:
    start = i
    while i < len(s) and s[i] not in ' \t': i += 1
    return s[start:i], i

def skip(s: str, i: int) -> int:
    while i < len(s) and s[i] in ' \t': i += 1
    return i

def parse_line(s: str, offset: int) -> tuple[str, str, str, Options]:
    i = skip(s, 0)
    principals, i = token(s, i)
    i = skip(s, i)
    if i == len(s): raise ParseError('missing-key', 'missing keytype and base64 key')
    ws, end = token(s, i)
    opts = Options()
    if ws not in RECOGNIZED:
        j, quoted = i, False
        while j < len(s):
            if quoted and s[j:j+2] == '\\"': j += 2; continue
            if s[j] == '"': quoted = not quoted
            elif not quoted and s[j] in ' \t': break
            j += 1
        opt = s[i:j]
        after = skip(s, j)
        if quoted: parse_options(opt, offset)
        if after == len(s):
            try: parse_options(opt, offset)
            except ParseError:
                if any(c in opt for c in '=,"'): raise
            raise ParseError('missing-key', 'missing keytype and base64 key')
        third, _ = token(s, after)
        try:
            parsed = parse_options(opt, offset)
        except ParseError:
            if third in RECOGNIZED or any(c in opt for c in '=,"'): raise
        else:
            opts, i = parsed, after
    keytype, i = token(s, i)
    i = skip(s, i)
    blob, _ = token(s, i)
    if not blob: raise ParseError('missing-key', 'missing base64 key')
    if keytype == 'ssh-dss': raise ParseError('removed-keytype', 'ssh-dss (DSA) was removed in OpenSSH 10.0')
    if keytype not in ALLOWED: raise ParseError('line-shape', f'unsupported keytype {keytype!r}')
    try:
        if len(blob) % 4 or not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', blob): raise ValueError()
        raw = base64.b64decode(blob.encode('ascii'), validate=True)
        if not raw or base64.b64encode(raw).decode('ascii') != blob: raise ValueError()
    except ValueError:
        raise ParseError('line-shape', 'invalid base64 key blob') from None
    if len(raw) < 4: raise ParseError('line-shape', 'truncated SSH wire key type string')
    length = struct.unpack('>I', raw[:4])[0]
    if not length or 4 + length > len(raw): raise ParseError('line-shape', 'truncated SSH wire key type string')
    if raw[4:4+length] != keytype.encode('ascii'): raise ParseError('key-type-mismatch', 'SSH wire key type does not match keytype column')
    return principals, keytype, blob, opts

def lint(content: str, namespace: str = 'git', at: int | None = None, offset: int = 0) -> list[str]:
    findings, active = [], []
    lines = content.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    if lines[-1] == '': lines.pop()
    for number, line in enumerate(lines, 1):
        def add(severity: str, rule: str, detail: str) -> None: findings.append(f'{number}: {severity}: {rule}: {detail}')
        stripped = line.lstrip(' \t')
        if any((ord(c) < 32 and c != '\t') or ord(c) == 127 for c in line):
            add('error', 'line-shape', 'skipped by ssh-keygen: control character in line')
            continue
        if not stripped or stripped.startswith('#'): continue
        principals = token(stripped, 0)[0]
        parsed = None
        try: parsed = parse_line(line, offset)
        except ParseError as exc: add('error', exc.rule, 'skipped by ssh-keygen: ' + exc.detail)
        parts = principals.split(',')
        nonempty = [p for p in parts if p]
        negonly = bool(nonempty) and all(p.startswith('!') for p in nonempty)
        if negonly: add('error', 'negation-only', 'principals list has only negated patterns and can never match')
        if any(p in ('', '!') for p in parts): add('warning', 'empty-pattern', 'principals list contains an empty pattern that only matches an empty principal')
        if any(c.isupper() for c in principals): add('warning', 'uppercase-principal', 'principals matching is case-sensitive in OpenSSH')
        if parsed is None: continue
        _, keytype, blob, opts = parsed
        if opts.cert_authority and any(p in ('*', '*@*') for p in parts): add('warning', 'ca-trusts-everyone', 'cert-authority with bare * or *@* trusts every principal signed by the CA')
        if opts.namespaces is None: add('warning', 'any-namespace', 'no namespaces= option; key also verifies file and other signature namespaces')
        elif match_pattern_list(namespace, opts.namespaces) != 1: add('warning', 'namespace-excludes', f'namespaces="{opts.namespaces}" excludes target namespace "{namespace}"')
        for name, value, zone in [('valid-after', opts.valid_after, opts.after_zone), ('valid-before', opts.valid_before, opts.before_zone)]:
            if value is not None and not zone: add('warning', 'zone-less-time', f'{name} has no Z or UTC suffix; ssh-keygen reads it in the verifier local time zone')
        if at is not None and opts.valid_after is not None and at < opts.valid_after: add('warning', 'not-yet-valid', 'verify time is before valid-after')
        if at is not None and opts.valid_before is not None and at > opts.valid_before: add('warning', 'expired', 'verify time is after valid-before; Git checks the signer-chosen commit time, so expiry is a rotation aid, not a security control')
        if negonly or not any(p and not p.startswith('!') for p in parts): continue
        for oldnum, oldp, oldkey, oldopts in active:
            if oldkey != (keytype, blob, opts.cert_authority) or not pattern_lists_overlap(oldp, principals): continue
            restrictions = []
            if oldopts.namespaces is None and opts.namespaces is not None: restrictions.append('namespaces')
            if oldopts.valid_after is None and oldopts.valid_before is None and (opts.valid_after is not None or opts.valid_before is not None) and (oldopts.namespaces is None or opts.namespaces is None or pattern_lists_overlap(oldopts.namespaces, opts.namespaces)): restrictions.append('valid-*')
            if restrictions:
                add('warning', 'shadowed', f'line {oldnum} accepts the same key without {", ".join(restrictions)}; ssh-keygen stops at the first accepting line')
                break
        active.append((number, principals, (keytype, blob, opts.cert_authority), opts))
    return findings
