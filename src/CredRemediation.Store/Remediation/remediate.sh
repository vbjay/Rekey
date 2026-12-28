#!/bin/sh
@@SUMMARY@@
#
# 1. BACK UP the files it names. It also keeps copies itself, but don't rely on those alone.
# 2. DRY RUN: it makes the changes in memory only, checks them, and shows what would differ. Read that.
# 3. Only then apply it, and test the programs that use the files.
#
# Dry run, changes nothing:    sudo sh ./@@NAME@@
# Change the files:            sudo sh ./@@NAME@@ --apply
# Add --show-secrets to see the whole lines, with the old and new secrets readable on the screen.
#
# A value is changed only where the old secret is still in that very setting. Everything else in the file stays as it is.
# The names below are encoded, so that nothing found on a computer can run as part of this script. The dry run shows them.
for py in python3 /usr/libexec/platform-python; do command -v "$py" >/dev/null 2>&1 && break; py=; done
[ -n "$py" ] || { echo "This script needs python3. Nothing was changed." >&2; exit 2; }
# -I: only the system's own modules. Without it a file named json.py in the current folder would run, as root.
CREDREM_SCRIPT="$0" exec "$py" -I - "$@" <<'CREDREM_END'
import base64, datetime, getpass, hashlib, json, os, re, shutil, socket, subprocess, sys, tempfile
from urllib.parse import quote, unquote

PLAN = '@@PLAN@@'
SECRET = '@@SECRET@@'  # one for each item, in order; it asks for an empty one

plan = json.loads(base64.b64decode(PLAN).decode('utf-8'))
apply, any_host, show_secrets = ('--apply' in sys.argv, '--any-host' in sys.argv, '--show-secrets' in sys.argv)
unknown = [a for a in sys.argv[1:] if a not in ('--apply', '--any-host', '--show-secrets')]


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
        known[key] = base64.b64encode(hashlib.pbkdf2_hmac('sha1', s.encode('utf-8', 'surrogatepass'), base64.b64decode(edit['salt']), plan['rounds'], 20)).decode()
    return known[key] == edit['old']


def change(text, edit, new):
    """Returns the file's text with the new value in place, and what it found there."""
    kind = edit['kind']
    spans = [(0, len(text))] if kind == 'text' else list((find_json if kind == 'json' else find_xml)(text, edit['location']))
    if not spans:
        return text, 'missing', [], None
    changed = done = 0
    diff, final = [], None
    for start, end in sorted(spans, reverse=True):
        value, where = expand(text[start:end], kind)
        for s, e, plain, how, outer in sorted(find_secrets(value, edit.get('component')), reverse=True):
            if pairs(plain) == new:
                done += 1
            elif is_old(pairs(plain), edit):
                a, b = start + where[s], start + where[e]
                written = protect(spell(new, how, outer), kind)
                first, last = (text.rfind('\n', 0, a) + 1, text.find('\n', b)) if show_secrets else (start, end)
                head, tail = text[first:a], text[b:len(text) if last < 0 else last].rstrip('\r')
                hidden = '<new secret>' if written == new else '<new secret, quoted or escaped for this file>'
                diff.append((text.count('\n', 0, a) + 1, head + (text[a:b] if show_secrets else '<old secret>') + tail, head + (written if show_secrets else hidden) + tail))
                text = text[:a] + written + text[b:]
                final = value[:s] + spell(new, how, outer) + value[e:]
                changed += 1
                break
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
        else:
            problems += 1
            show('  NOT FOUND  %s : the setting isn\'t in this file any more' % what if result == 'missing' else '  LEFT ALONE  %s : it holds another value than the old secret' % what)
    return text, saved, here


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
    stop('Unknown option %s. Use --apply to change the files, --any-host to run on another computer, --show-secrets to see the secrets.' % unknown[0])
name, wanted = socket.gethostname(), plan['host'].lower()
wrong = ''
if wanted and wanted not in (name.lower(), name.split('.')[0].lower()) and not wanted.startswith(name.lower() + '-wsl'):
    wrong = 'this computer is %s' % name
elif wanted and plan.get('machine'):
    # The name fits. The system's own id, hashed the way credgather does it, tells apart two computers with one name.
    try:
        with open('/etc/machine-id') as f:
            own_id = f.read()
    except OSError:
        own_id = ''
    if hashlib.sha256(('credrem-machine-1|os|' + own_id.strip().strip('{}').lower()).encode()).hexdigest() != plan['machine']:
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
files, vaults = {}, {}
for edit in plan['edits']:
    (vaults if edit['kind'] == 'text' else files).setdefault(edit['file'], []).append(edit)
if vaults:
    AZ = shutil.which('az')
    if not AZ:
        stop('This needs the Azure CLI (az). Nothing was changed.')
    temp = tempfile.mkdtemp(prefix='credrem-')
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
                backup = os.path.join(os.path.dirname(os.path.abspath(os.environ.get('CREDREM_SCRIPT', '.'))), 'credrem-backup-%s-%s' % (name, datetime.datetime.now().strftime('%Y%m%d-%H%M%S')))
                os.mkdir(backup, 0o700)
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
CREDREM_END
