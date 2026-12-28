#!/bin/sh
@@SUMMARY@@
#
# 1. BACK UP the files it names. It also keeps copies itself, but don't rely on those alone.
# 2. DRY RUN: it makes the changes in memory only, checks them, and shows what would differ. Read that.
# 3. Only then apply it, and test the programs that use the files.
#
# Dry run, changes nothing:    sudo sh ./@@NAME@@
# Change the files:            sudo sh ./@@NAME@@ --apply
# It never shows the old or the new secret.
#
# A value is changed only where the old secret is still in that very setting. Everything else in the file stays as it is.
# The names below are encoded, so that nothing found on a computer can run as part of this script. The dry run shows them.
for py in python3 /usr/libexec/platform-python; do command -v "$py" >/dev/null 2>&1 && break; py=; done
[ -n "$py" ] || { echo "This script needs python3. Nothing was changed." >&2; exit 2; }
# -I: only the system's own modules. Without it a file named json.py in the current folder would run, as root.
REKEY_SCRIPT="$0" exec "$py" -I - "$@" <<'REKEY_END'
import base64, datetime, getpass, hashlib, json, os, re, shutil, socket, subprocess, sys, tempfile
from urllib.parse import quote, unquote

PLAN = '@@PLAN@@'
SECRET = '@@SECRET@@'  # one for each item, in order; it asks for an empty one

plan = json.loads(base64.b64decode(PLAN).decode('utf-8'))
apply, any_host = ('--apply' in sys.argv, '--any-host' in sys.argv)
unknown = [a for a in sys.argv[1:] if a not in ('--apply', '--any-host')]


def stop(text):
    print(text, file=sys.stderr)
    sys.exit(2)


def show(text):
    print(re.sub(r'[\x00-\x1f\x7f-\x9f]', '?', text).encode(sys.stdout.encoding or 'ascii', 'replace').decode(sys.stdout.encoding or 'ascii'))


XML = {'amp': '&', 'lt': '<', 'gt': '>', 'quot': '"', 'apos': "'"}
JSON = {'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f'}


def expand(raw, kind):
    """Text of a value as programs read it, with where each character starts in the file's own spelling of it."""
    text, where = [], []
    for m in re.finditer(r'\\u[0-9a-fA-F]{4}|\\.|[\s\S]' if kind == 'json' else r'&[^;&\s]+;|[\s\S]' if kind == 'xml' else r'[\s\S]', raw):
        v = m.group()
        if len(v) > 1:
            if kind == 'json':
                v = chr(int(v[2:], 16)) if v[1] == 'u' else JSON.get(v[1], v[1])
            elif re.match(r'&#x[0-9a-fA-F]+;$', v):
                v = chr(int(v[3:-1], 16))
            elif re.match(r'&#[0-9]+;$', v):
                v = chr(int(v[2:-1]))
            else:
                v = XML.get(v[1:-1], v)
        for c in v:
            text.append(c)
            where.append(m.start())
    where.append(len(raw))
    return ''.join(text), where


def pairs(text):
    """Joins the two halves JSON writes characters outside the basic plane with."""
    return text.encode('utf-16', 'surrogatepass').decode('utf-16', 'replace')


def protect(s, kind):
    """Only plain ASCII comes out, so it fits whatever encoding the file has."""
    if kind == 'text':
        return s
    if kind == 'json':
        return json.dumps(s)[1:-1].replace('\x7f', '\\u007f')
    named = {v: '&%s;' % k for k, v in XML.items()}
    return ''.join(named.get(c) or (c if 32 <= ord(c) <= 126 else '&#x%X;' % ord(c)) for c in s)


def find_json(text, location):
    """Where the setting's value is in the file, without the quotes around it. Can be several."""
    stack = []  # [is array, key, after the colon]
    for m in re.finditer(r'//[^\r\n]*|/\*[\s\S]*?\*/|"[^"\\]*(?:\\[\s\S][^"\\]*)*"|[{}\[\],:]|[^\s{}\[\],:"/]+', text):
        v = m.group()
        if v[0] == '/':
            continue
        if v == '{':
            stack.append([False, '', False])
        elif v == '[':
            stack.append([True, '0', True])
        elif not stack:
            continue
        elif v in '}]':
            stack.pop()
        elif v == ',':
            if stack[-1][0]:
                stack[-1][1] = str(int(stack[-1][1]) + 1)
            else:
                stack[-1][2] = False
        elif v == ':':
            stack[-1][2] = True
        elif v[0] == '"':
            if not stack[-1][2]:
                stack[-1][1] = pairs(expand(v[1:-1], 'json')[0])
            elif ':'.join(s[1] for s in stack) == location:
                yield m.start() + 1, m.end() - 1


TAG = re.compile(r'''<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<!DOCTYPE[^>\[]*(?:\[[\s\S]*?\]\s*)?>|</[^>]*>|'''
                 r'''<(?P<name>[^\s/>!?]+)(?P<attributes>(?:\s+[^\s=/>]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(?P<empty>/?)>''')


def find_xml(text, location):
    stack = []  # (name, location when it is a <setting>)
    for m in TAG.finditer(text):
        if m.group().startswith('</'):
            if stack:
                stack.pop()
            continue
        if m.group('name') is None:
            continue
        name = m.group('name').split(':')[-1]
        parent = '/'.join(s[0] for s in stack)
        path = parent + '/' + name if parent else name
        attributes = {}
        for a in re.finditer(r'''([^\s=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')''', m.group('attributes')):
            g = 2 if a.group(2) is not None else 3
            span = m.start('attributes') + a.start(g), m.start('attributes') + a.end(g)
            attributes[a.group(1)] = span
            if path + '/@' + a.group(1).split(':')[-1] == location:
                yield span

        def read(n):
            return expand(text[slice(*attributes[n])], 'xml')[0] if n in attributes else None
        if name == 'add':
            n, k = read('name'), read('key')
            if 'connectionString' in attributes and "%s/add[@name='%s']" % (parent, '(unnamed)' if n is None else n) == location:
                yield attributes['connectionString']
            if k is not None and 'value' in attributes and "%s/add[@key='%s']" % (parent, k) == location:
                yield attributes['value']
        if name == 'value' and stack and stack[-1][1] == location:
            end = text.find('<', m.end())
            if end > m.end() and text.startswith('</', end):
                yield m.end(), end
        if not m.group('empty'):
            stack.append((name, "%s/setting[@name='%s']" % (parent, read('name')) if name == 'setting' else ''))


def find_secrets(t, component):
    """The places inside a value where a secret can be: all of it, a URL's password, or a connection string's."""
    if t.strip():
        start = t.index(t.strip())
        yield start, start + len(t.strip()), t.strip(), 'all', ''
    m = re.match(r'\s*[^\s:/?#]+://[^/?#:\s]*:([^/?#\s]*)@[^/?#@\s]*', t)
    if m:
        yield m.start(1), m.end(1), unquote(m.group(1)), 'url', ''
    wrapper = re.search(r'''(?i)provider connection string\s*=\s*(["'])''', t)
    keys = re.escape(component) if component else 'password|pwd|pass|passwd'
    for p in re.finditer(r'''(?i)(?:^|[;"'])\s*(?:%s)\s*=\s*''' % keys, t):
        at = p.end()
        outer = wrapper.group(1) if wrapper and wrapper.end() <= at else ''
        q = ''
        if outer and t.startswith(outer * 2, at):
            q = outer * 2
        elif t[at:at + 1] in ('"', "'") and t[at] != outer:
            q = t[at]
        if q:
            end = at + len(q)
            while True:
                end = t.find(q, end)
                if end < 0 or not t.startswith(q, end + len(q)):
                    break
                end += 2 * len(q)
            if end < 0:
                continue
            plain, stop_at = t[at + len(q):end].replace(q * 2, q), end + len(q)
        else:
            stop_at = min([i for i in (t.find(c, at) for c in ';' + outer) if i >= 0] or [len(t)])
            plain = t[at:stop_at].rstrip()
            stop_at = at + len(plain)
        if outer and len(q) != 2:
            plain = plain.replace(outer * 2, outer)
        yield at, stop_at, plain, 'pair', outer


def spell(s, how, outer):
    if how == 'url':
        return quote(s, safe='')
    if how == 'pair' and re.search(r'''[;"']|^[=\s]|\s$''', s):
        q = '"' if "'" in s and '"' not in s else "'"
        s = q + s.replace(q, q * 2) + q
    return s.replace(outer, outer * 2) if outer else s


known = {}


def is_old(s, edit):
    key = edit['salt'], s
    if key not in known:
        known[key] = base64.b64encode(hashlib.pbkdf2_hmac('sha1', s.encode('utf-8', 'surrogatepass'), base64.b64decode(edit['salt']), edit['rounds'], 20)).decode()
    return known[key] == edit['old']


# ---- Files without a structure this script knows: the scan recorded the line and how long the secret is, and the hash tells which text on that line it is.
SPELLINGS = {
    '': r'[\s\S]',
    'xml': r'&[^;&\s]+;|[\s\S]',
    'json': r'\\u[0-9a-fA-F]{4}|\\.|[\s\S]',
    'url': r'%[cCdD][0-9a-fA-F]%[0-9a-fA-F]{2}|%[eE][0-9a-fA-F](?:%[0-9a-fA-F]{2}){2}|%[fF][0-9a-fA-F](?:%[0-9a-fA-F]{2}){3}|%[0-9a-fA-F]{2}|[\s\S]',
    "''": r"''|[\s\S]",
    '""': r'""|[\s\S]',
}
BEFORE, AFTER = re.compile(r'''(?:^|[\s"'`=:,;@>(/|%\[{]|(?:^|\s)-[A-Za-z])$'''), re.compile(r'''(?:$|[\s"'`<@;,)&|\]}\\])''')
PLAIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*$')


def readings(line):
    """The line as programs may read it, one character for each 16 bits as the scan counted them, with where each starts."""
    for how, pattern in SPELLINGS.items():
        if how and ('&' if how == 'xml' else '\\' if how == 'json' else '%' if how == 'url' else how) not in line:
            continue
        text, where = [], []
        for m in re.finditer(pattern, line):
            v = m.group()
            if len(v) > 1:
                v = expand(v, how)[0] if how in ('xml', 'json') else unquote(v) if how == 'url' else v[0]
            wide = v.encode('utf-16-le', 'surrogatepass')
            for i in range(0, len(wide), 2):
                text.append(chr(wide[i] + 256 * wide[i + 1]))
                where.append(m.start())
        where.append(len(line))
        yield how, ''.join(text), where


def wide_length(s):
    return len(s.encode('utf-16-le', 'surrogatepass')) // 2


def candidates(line, length):
    """Every text of that length on the line which starts and ends where a value can: (start, end, text, spelling, what comes before it inside base64)."""
    seen = set()
    for how, text, where in readings(line):
        for s in range(len(text) - length + 1):
            a, b = where[s], where[s + length]
            if (a, b) in seen or s and where[s] == where[s - 1] or not BEFORE.search(line[max(0, a - 3):a]) or not AFTER.match(line[b:b + 1]):
                continue
            seen.add((a, b))
            yield a, b, pairs(text[s:s + length]), how, ''
    for m in re.finditer(r'(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{2,}={0,2}(?![A-Za-z0-9+/=_-])', line):
        try:
            inside = base64.b64decode(m.group(), validate=True).decode('utf-8')
        except ValueError:
            continue
        end = '\n' if inside.endswith('\n') else ''
        inside = inside[:-1] if end else inside
        for before in ('', inside[:inside.find(':') + 1]):  # "login:password", as Docker and npm keep it
            if wide_length(inside[len(before):]) == length:
                yield m.start(), m.end(), inside[len(before):], 'base64' + end, before


def open_quote(before, after, syntax):
    """The quote that this place on the line is inside of, or nothing."""
    q = ''
    i = 0
    while i < len(before):
        c = before[i]
        if c == '\\' and syntax not in ('powershell', 'batch'):
            i += 1
        elif q and c == q:
            q = ''
        elif not q and c in '"\'':
            q = c
        i += 1
    return q if q and q in after else ''


def spell_here(new, line, start, end, how, inside, syntax):
    """The new value as this place needs it, or None when that isn't certain."""
    before, after = line[:start], line[end:]
    if how.startswith('base64'):
        return base64.b64encode((inside + new + how[6:]).encode('utf-8')).decode()
    if PLAIN.match(new) and (syntax != 'yaml' or open_quote(before, after, syntax) or re.search('[A-Za-z]', new) and not re.match(r'(?i)(?:true|false|yes|no|on|off|null|y|n|[0-9.]+e[0-9]+|0x[0-9a-f]+)$', new)):
        return new
    if re.search(r'[A-Za-z][A-Za-z0-9+.-]*://[^\s/@:"\']*:$', before) and after.startswith('@'):
        return None if syntax in ('batch', 'ini') else quote(new, safe='')
    if re.search(r'''[;"'][ \w]+=\s*$''', before) or re.match(r'\s*;\s*[ \w]+=', after):  # inside a connection string
        if re.search(r'''[;"'=\\$`\s]''', new):
            return None
    q = open_quote(before, after, syntax)
    if syntax == 'xml':
        return protect(new, 'xml')
    if syntax == 'json':
        return protect(new, 'json') if q == '"' else None
    if syntax == 'yaml':
        if q:
            return protect(new, 'json') if q == '"' else new.replace("'", "''")
        whole = re.search(r'(?:^|\s)(?:-|[^\s#"\'=]+:)\s+$', before) and re.match(r'\s*(?:#|$)', after)
        return '"' + protect(new, 'json') + '"' if whole else None
    if syntax == 'shell':
        if q:
            return re.sub(r'([\\"$`])', r'\\\1', new) if q == '"' else None if "'" in new else new
        return None if "'" in new else "'" + new + "'"
    if syntax == 'env':
        if q:
            return None if re.search(r'["\\$`]' if q == '"' else "'", new) else new
        return "'" + new + "'" if before.endswith('=') and "'" not in new and re.match(r'\s*(?:#|$)', after) else None
    if syntax == 'sql':
        return new.replace("'", "''") if q == "'" and '\\' not in new else None
    if syntax == 'php':
        return re.sub(r"([\\'])" if q == "'" else r'([\\"$])', r'\\\1', new) if q else None
    if syntax == 'powershell':
        return new.replace("'", "''") if q == "'" else None if not q or re.search('["`$]', new) else new
    if syntax == 'ini':
        return None if re.search(r'''["'#;%\\$]''', new) else new
    if syntax == 'words':
        return None if re.search(r'[\s:\\"#]', new) else new
    if syntax == 'text':
        return None if re.search(r'''[\s"'\\]''', new) else new
    return None if not q or re.search(r'''["'\\$#`%&^!]''', new) else new  # code and batch files


def lines_for(text, edit):
    """Where to look: the recorded line, or when it isn't the setting's any more, the lines with the setting's name, nearest first."""
    lines = text.split('\n')
    at, name = edit['line'] - 1, edit['name'].lower()
    more = 5 if edit['syntax'] in ('xml', 'json') else 0  # a tag or an object can go on for some lines
    first = [i for i in range(at, at + more + 1) if 0 <= i < len(lines)]
    if name and not any(name in lines[i].lower() for i in first):
        named = sorted((i for i, l in enumerate(lines) if name in l.lower()), key=lambda i: abs(i - at))[:20]
        first += [j for i in named for j in range(i, min(i + more + 1, len(lines)))]
    starts = [0]
    for l in lines:
        starts.append(starts[-1] + len(l) + 1)
    seen = set()
    for i in first:
        if i not in seen:
            seen.add(i)
            yield i, starts[i], lines[i].rstrip('\r')


def change_line(text, edit, new):
    done, tries = False, 120  # each try takes about half a second, so that nobody can guess the secret from this script
    for number, start, line in lines_for(text, edit):
        if any(c[2] == new for c in candidates(line, wide_length(new))):
            done = True
            continue
        named = max(line.lower().find(edit['name'].lower()), 0)
        found = sorted(candidates(line, edit['length']), key=lambda c: (c[0] < named, abs(c[0] - named)))[:tries]
        hit = next((c for c in found if is_old(c[2], edit)), None)
        tries -= len(found)
        if not hit:
            continue
        a, b, _, how, inside = hit
        written = spell_here(new, line, a, b, how, inside, edit['syntax'])
        if written is None:
            return text, 'quoting', [], None
        hidden = '<new secret>' if written == new else '<new secret, quoted or encoded for this file>'
        # Only the name before it is shown: there can be other secrets on the line.
        shown, rest = re.search(r'''[^\s"'=:]*["'\s=:]*$''', line[:a]).group(), ' ...' if line[b:].strip() else ''
        diff = [(number + 1, shown + '<old secret>' + rest, shown + hidden + rest)]
        return text[:start + a] + written + text[start + b:], 'change', diff, None
    return text, 'done' if done else 'other', [], None


def set_attributes(text, at, wanted):
    """Gives the element that has a value at this place these attributes too. Returns the text and what differs."""
    tag = next(m for m in TAG.finditer(text) if m.start() < at < m.end())
    have, end = {}, at
    for a in re.finditer(r'''([^\s=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')''', tag.group('attributes')):
        g = 2 if a.group(2) is not None else 3
        start, stop_at = tag.start('attributes') + a.start(g), tag.start('attributes') + a.end(g)
        have[a.group(1)] = start, stop_at
        if start == at:
            end = stop_at + 1
    edits, diff = [], []
    for name, value in wanted.items():
        s, e = have.get(name, (end, end))
        now = expand(text[s:e], 'xml')[0]
        if name in have and now == value:
            continue
        edits.append((s, e, value if name in have else ' %s="%s"' % (name, value)))
        diff.append((text.count('\n', 0, s) + 1, '%s="%s"' % (name, now) if name in have else '(no %s)' % name, '%s="%s"' % (name, value)))
    for s, e, new in sorted(edits, reverse=True):
        text = text[:s] + new + text[e:]
    return text, diff


def change(text, edit, new):
    """Returns the file's text with the new value in place, and what it found there."""
    kind = edit['kind']
    if kind == 'line':
        return change_line(text, edit, new)
    spans = [(0, len(text))] if kind == 'text' else list((find_json if kind == 'json' else find_xml)(text, edit['location']))
    if not spans:
        return text, 'missing', [], None
    changed = done = 0
    diff, final = [], None
    for start, end in sorted(spans, reverse=True):
        value, where = expand(text[start:end], kind)
        holds = False
        for s, e, plain, how, outer in sorted(find_secrets(value, edit.get('component')), reverse=True):
            if pairs(plain) == new:
                done += 1
                holds = True
            elif is_old(pairs(plain), edit):
                a, b = start + where[s], start + where[e]
                written = protect(spell(new, how, outer), kind)
                first, last = start, end
                head, tail = text[first:a], text[b:last].rstrip('\r')
                hidden = '<new secret>' if written == new else '<new secret, quoted or escaped for this file>'
                diff.append((text.count('\n', 0, a) + 1, head + '<old secret>' + tail, head + hidden + tail))
                text = text[:a] + written + text[b:]
                final = value[:s] + spell(new, how, outer) + value[e:]
                changed += 1
                holds = True
                break
        if holds and edit.get('set'):
            text, more = set_attributes(text, start, edit['set'])
            diff += more
            changed += 1 if more else 0
    return text, 'change' if changed else 'done' if done else 'other', sorted(diff), final


def change_all(text, edits):
    """Makes every change to one file or secret in memory, and says what it did."""
    global problems
    here, saved = 0, {}
    for edit in edits:
        new = values[edit['item']]
        if not new:
            continue
        what = edit['label']
        after, result, diff, value = change(text, edit, new)
        if result == 'change':
            if change(after, edit, new)[1] != 'done':
                problems += 1
                show('  PROBLEM  %s : the new value would not read back, so it is left alone' % what)
                continue
            text = after
            saved[edit['location']] = value
            here += 1
            show(('  CHANGE  ' if apply else '  would change  ') + what)
            for line, old, fresh in diff:
                print('    line %d' % line)
                show('    - ' + old)
                show('    + ' + fresh)
        elif result == 'done':
            show('  already new  ' + what)
        elif result == 'quoting':
            problems += 1
            show('  BY HAND  %s : this value has characters that would need quoting here, and how isn\'t certain. One of only letters, digits, "." "-" and "_" always works' % what)
            by_hand(edit['file'], edit['line'], 'Put the new value of %s there.' % what)
        else:
            problems += 1
            show('  NOT FOUND  %s : the setting isn\'t in this file any more' % what if result == 'missing' else '  LEFT ALONE  %s : it holds another value than the old secret' % what)
    return text, saved, here


hand = {}


def by_hand(path, line, step, how=()):
    hand.setdefault((path, line), []).append((step, tuple(how)))


def show_hand():
    """What is left for a person, with commands to copy. Nothing is opened: this may be a server without a screen."""
    if not hand:
        return
    editors = [(e, o) for e, o in (('code', '-g %s:%d'), ('codium', '-g %s:%d'), ('subl', '%s:%d'), ('kate', '%s -l %d'), ('gedit', '%s +%d'), ('nano', '+%d %s'), ('vim', '+%d %s'), ('vi', '+%d %s'), ('emacs', '+%d %s')) if shutil.which(e)]
    # The desktop ones only where there is a desktop.
    if not (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY')) and os.environ.get('TERM_PROGRAM') != 'vscode':
        editors = [e for e in editors if e[0] in ('nano', 'vim', 'vi', 'emacs')]
    if any(e == 'vim' for e, _ in editors):
        editors = [e for e in editors if e[0] != 'vi']
    print()
    print('BY HAND: %d place(s) that no script can change' % len(hand))
    for (path, line), steps in hand.items():
        print()
        show('%s%s' % (path, ', line %d' % line if line else ''))
        for s in dict.fromkeys(s for s, _ in steps):
            show('  ' + s)
        how = next((h for _, h in steps if h), ())
        if re.search('[\x00-\x1f\x7f]', path):
            continue
        real = path.split('!/')[0]
        folder, leaf = os.path.split(real)
        # A leading dash would be an option.
        def quote(name):
            return "'" + ('./' + name if name.startswith('-') else name).replace("'", "'\\''") + "'"
        quoted = quote(leaf)
        if how:
            try:
                owner = os.stat(real).st_uid
                if owner != os.geteuid():
                    show('  It belongs to another account, which should own the new one too. First: sudo -H -u \'#%d\' -s' % owner)
            except OSError:
                pass
        show("    cd '%s'" % folder.replace("'", "'\\''"))
        if real != path:
            continue
        for h in how:
            show('  ' + re.sub(r'\{key([.\w]*)\}', lambda m: quote(leaf + m.group(1)), h))
        if how:
            continue # nothing to edit in a key
        for e, options in editors[:4]:
            show('    %s %s' % (e, options % ((line or 1, quoted) if options.startswith('+') else (quoted, line or 1))))


def run(command, folder, text=None):
    """Runs a program with no secret on its command line: values go in by its input or by a file."""
    p = subprocess.run(command, cwd=folder, input=text, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=ENV, **({} if text is not None else {'stdin': subprocess.DEVNULL}))
    return p.returncode, p.stdout.decode('utf-8', 'replace').strip()


def az(*arguments):
    code, out = run([AZ] + list(arguments) + ['--only-show-errors'], temp)
    if code:
        raise OSError(out)
    return out


def put(name, text):
    with open(os.open(os.path.join(temp, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8', newline='') as f:
        f.write(text)
    return '@' + name


def clean():
    for f in os.listdir(temp):
        os.remove(os.path.join(temp, f))


def read_vault(edit):
    try:
        az('keyvault', 'secret', 'download', '--vault-name', edit['vault'], '--name', edit['location'], '--file', 'old', '--encoding', 'utf-8', '--output', 'none')
        with open(os.path.join(temp, 'old'), encoding='utf-8', newline='') as f:
            return f.read()
    finally:
        clean()


def change_vault(edits):
    global changes
    vault, secret = edits[0]['vault'], edits[0]['location']
    text, _, here = change_all(read_vault(edits[0]), edits)
    if not here:
        return
    show('  %s: az keyvault secret set --vault-name %s --name %s (the value goes in by file)' % ('running' if apply else 'would run', vault, secret))
    if apply:
        # A new version starts without the old one's content type and tags, so they are given again.
        was = json.loads(az('keyvault', 'secret', 'show', '--vault-name', vault, '--name', secret, '--query', '{type:contentType,tags:tags,expires:attributes.expires}', '--output', 'json'))
        try:
            more = ['--content-type', put('type', was['type'])] if was.get('type') else []
            tags = [put('tag%d' % i, '%s=%s' % t) for i, t in enumerate((was.get('tags') or {}).items())]
            az('keyvault', 'secret', 'set', '--vault-name', vault, '--name', secret, '--value', put('value', text), '--output', 'none', *(more + (['--tags'] + tags if tags else [])))
        finally:
            clean()
        if read_vault(edits[0]) != text:
            raise OSError('The vault does not hold what was sent to it.')
        print('  The old version is still in the vault. Disable it when everything works.')
        if was.get('expires'):
            show('  The old version had an expiry date (%s); the new one has none. Set it if you need one.' % was['expires'])
    changes += here


def decode(data):
    for mark, encoding in ((b'\xef\xbb\xbf', 'utf-8'), (b'\xff\xfe', 'utf-16-le'), (b'\xfe\xff', 'utf-16-be')):
        if data.startswith(mark):
            return data[len(mark):].decode(encoding), encoding, mark
    try:
        return data.decode('utf-8'), 'utf-8', b''
    except UnicodeDecodeError:
        return data.decode('latin-1'), 'latin-1', b''  # an older encoding: every byte stays as it is


def write(path, data):
    # Into the existing file, which keeps its owner and permissions.
    with open(path, 'r+b') as f:
        f.write(data)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())


if unknown:
    stop('Unknown option %s. Use --apply to change the files, --any-host to run on another computer.' % unknown[0])
name, wanted = socket.gethostname(), plan['host'].lower()
wrong = ''
if wanted and wanted not in (name.lower(), name.split('.')[0].lower()) and not wanted.startswith(name.lower() + '-wsl'):
    wrong = 'this computer is %s' % name
elif wanted and plan.get('machine'):
    # The name fits. The system's own id, hashed the way rekey-scan does it, tells apart two computers with one name.
    try:
        with open('/etc/machine-id') as f:
            own_id = f.read()
    except OSError:
        own_id = ''
    if hashlib.sha256(('rekey-machine-1|os|' + own_id.strip().strip('{}').lower()).encode()).hexdigest() != plan['machine']:
        wrong = 'this is another computer with the same name, or its system was installed again since the scan'
if wrong and not any_host:
    stop('This script is for %s, but %s. Nothing was changed. If it is the right one, add --any-host.' % (plan['host'], wrong))
values = []
for item, held in zip(plan['items'], SECRET.split(',')):
    values.append(base64.b64decode(held).decode('utf-8'))
    if not held:
        show('New value for %s (empty leaves it as it is)' % item)
        values[-1] = getpass.getpass('New value: ')
        if values[-1] != getpass.getpass('Again: '):
            stop('Not the same twice. Nothing was changed.')

if not apply:
    print('DRY RUN: this only shows what would change.')
problems = changes = count = 0
backup = None
ENV = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1')
ENV.pop('APPDATA', None)  # dotnet would save user secrets there instead of in the home folder
for m in plan['manual']:
    by_hand(m['file'], m['line'], m['step'], m['how'])
files, vaults = {}, {}
for edit in plan['edits']:
    (vaults if edit['kind'] == 'text' else files).setdefault(edit['file'], []).append(edit)
if vaults:
    AZ = shutil.which('az')
    if not AZ:
        stop('This needs the Azure CLI (az). Nothing was changed.')
    temp = tempfile.mkdtemp(prefix='rekey-')
    ENV['AZURE_EXTENSION_DIR'] = temp + '-no-extensions'  # not needed, and a broken one stops az
    try:
        # One sign-in for every vault below, and none when az has a session that still works.
        try:
            az('account', 'get-access-token', '--output', 'none')
        except OSError:
            print('Signing in to Azure (az login)...')
            sys.stdout.flush()
            try:
                keyboard = open('/dev/tty')
            except OSError:
                keyboard = subprocess.DEVNULL
            if subprocess.call([AZ, 'login', '--output', 'none'], stdin=keyboard, env=ENV):
                stop('Not signed in to Azure. Nothing was changed.')
        for path, edits in vaults.items():
            print()
            show(path)
            try:
                change_vault(edits)
            except (OSError, ValueError) as e:
                problems += 1
                show('  FAILED: %s' % e)
    finally:
        shutil.rmtree(temp, ignore_errors=True)
store = os.path.join(os.path.expanduser('~'), '.microsoft', 'usersecrets')
dotnet = None
for path, edits in files.items():
    secrets_of = edits[0].get('userSecrets')
    if secrets_of:
        path = os.path.join(store, secrets_of, 'secrets.json')
    # This user's own user secrets are changed by their own command. Another user's can only be changed in the file.
    folder, leaf = os.path.split(path)
    own = os.path.basename(folder) if leaf == 'secrets.json' and os.path.dirname(folder) == store and re.match(r'[\w.-]+$', os.path.basename(folder)) else None
    print()
    show(path)
    try:
        if not os.path.isfile(path):
            problems += 1
            show('  NOT FOUND: run this as the user whose secrets they are: ' + edits[0]['file'] if secrets_of else '  NOT FOUND: the file is gone or was moved, or this user may not see it')
            continue
        with open(path, 'rb') as f:
            before = f.read()
        text, encoding, mark = decode(before)
        text, saved, here = change_all(text, edits)
        if not here:
            continue
        if own:
            if dotnet is None:
                dotnet = shutil.which('dotnet') or ''
                if dotnet and run([dotnet, '--version'], '/')[0]:
                    dotnet = ''
            if dotnet:
                for key in saved:
                    show('  %s: dotnet user-secrets set --id %s, for %s (the value goes in by its input)' % ('running' if apply else 'would run', own, key))
            else:
                own = None
                print('  There is no .NET SDK here for "dotnet user-secrets", so the file itself is edited.')
        if not apply and not os.access(path, os.W_OK):
            problems += 1
            show("  CAN'T WRITE: this user may not change the file. Run it with sudo.")
        if apply:
            if backup is None:
                backup = os.path.join(os.path.dirname(os.path.abspath(os.environ.get('REKEY_SCRIPT', '.'))), 'rekey-backup-%s-%s' % (name, datetime.datetime.now().strftime('%Y%m%d-%H%M%S')))
                base, n = backup, 1
                while True:
                    try:
                        os.mkdir(backup, 0o700)
                        break
                    except FileExistsError:  # from a run in the same second
                        n += 1
                        backup = '%s-%d' % (base, n)
            count += 1
            copy = '%03d-%s' % (count, os.path.basename(path))
            with open(os.open(os.path.join(backup, copy), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
                f.write(before)
            with open(os.path.join(backup, 'files.txt'), 'a', encoding='utf-8', errors='surrogateescape') as f:
                f.write('%s = %s\n' % (copy, path))
            if own:
                code, out = run([dotnet, 'user-secrets', 'set', '--id', own], '/', json.dumps(saved).encode('ascii'))
                with open(path, 'rb') as f:
                    after = decode(f.read())[0]
                if code or any(e['location'] in saved and values[e['item']] and change(after, e, values[e['item']])[1] != 'done' for e in edits):
                    raise OSError('dotnet user-secrets did not save it. ' + out)
                changes += here
                continue
            data = mark + text.encode(encoding)
            try:
                write(path, data)
            except OSError:
                try:
                    write(path, before)
                except OSError:
                    pass
                raise
            with open(path, 'rb') as f:
                if f.read() != data:
                    raise OSError('The file does not hold what was written to it. Something else changed it at the same time.')
        changes += here
    except (OSError, ValueError) as e:
        problems += 1
        show('  FAILED: %s' % e)
show_hand()
print()
if apply:
    print('%d value(s) changed, %d problem(s).' % (changes, problems))
    if backup:
        show('The files as they were are in %s. They hold the old secret: delete them when everything works. files.txt says where each belongs.' % backup)
    if changes:
        print('Programs that read their settings only at the start must be restarted.')
    if SECRET.strip(','):
        print('This script holds new secrets. Delete it when you are done.')
else:
    print('DRY RUN, nothing was changed: %d value(s) would change, %d problem(s). Run it again with --apply to change them.' % (changes, problems))
sys.exit(1 if problems else 0)
REKEY_END
