#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Linux Endpoint Check - FULL SYSTEM REPORT  (READ-ONLY)
  - It only READS information. It changes NO setting on the system.
  - Same report as the Windows EndpointCheck.ps1: every issue is Critical / High / Medium / Low, each with its proof (PoC).
  - A check that cannot be proven is listed as NOT CHECKED (never guessed as BAD).
  - It saves an HTML report and (if Chrome/Chromium/Edge is installed) a PDF, in the same folder as this script.
  - Needs Python 3.6 or newer and root rights (it asks for the sudo password by itself).
  - Run:  sudo python3 EndpointCheck_Linux.py     (or use Run_EndpointCheck.sh / Run_EndpointCheck.bat)
  - Use only on systems you are authorized to assess.
"""

# ===== SETTINGS YOU CAN EDIT (optional) =====================================
APPROVED_ADMINS       = []     # approved extra sudo users, e.g. ['john']
APPROVED_SOFTWARE     = []     # risky software the client approved, e.g. ['transmission']
APPROVED_SHARES       = []     # Samba/NFS shares the client approved, e.g. ['Data']
APPROVED_REMOTE_TOOLS = []     # remote tools the client approved, e.g. ['AnyDesk']
REQUIRE_USB_BLOCKED   = True   # set False if the client allows USB storage
CHECK_ONLINE          = True   # set False to skip the check that needs internet (pending security updates on RHEL family)
PROXY_ALLOWED         = False  # set True if the client uses a proxy server
CLIENT_NAME           = ''     # optional client name. Empty = the cover shows only the PC's IP address
PREPARED_BY           = 'InfoSecInfra LLP'
SHOW_LOGO             = False  # set True to show the company logo on the cover
CLASSIFICATION        = 'Confidential'
DEVICE_PREFIX         = ''     # issue ID prefix, e.g. 'MRT' gives MRT-01. Empty = made from the host name
# =============================================================================

import os, sys, re, time, json, glob, stat, socket, shutil, subprocess, datetime, base64, gzip, struct, html as _html
try:
    import pwd, grp
except ImportError:
    print('This script is for Linux only. On Windows use Run_EndpointCheck.bat'); sys.exit(1)

if sys.version_info < (3, 6):
    print('Python 3.6 or newer is needed.'); sys.exit(1)
if not sys.platform.startswith('linux'):
    print('This script is for Linux only. On Windows use Run_EndpointCheck.bat'); sys.exit(1)

SCRIPT_PATH = os.path.abspath(__file__)
SCRIPT_DIR = os.path.dirname(SCRIPT_PATH)
os.environ['PATH'] = os.environ.get('PATH', '') + ':/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin'
os.environ['LC_ALL'] = 'C'
NOW = datetime.datetime.now()
T0 = time.time()

# ---------------------------------------------------------------- helpers
def run(cmd, timeout=30, shell=False):
    """Run a command. Returns (return code, output). Never raises. rc = -1 if it could not run."""
    try:
        p = subprocess.run(cmd, shell=shell, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=timeout, stdin=subprocess.DEVNULL, errors='replace')
        return p.returncode, (p.stdout or '')
    except Exception:
        try:
            p = subprocess.run(cmd, shell=shell, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=timeout, stdin=subprocess.DEVNULL)
            return p.returncode, (p.stdout or b'').decode('utf-8', 'replace')
        except Exception:
            return -1, ''

def which(name):
    return shutil.which(name)

def read(path, default=''):
    try:
        with open(path, 'r', errors='replace') as f:
            return f.read()
    except Exception:
        return default

def lines_of(path):
    return read(path).splitlines()

def active_lines(path):
    """Lines of a config file without comments and blank lines."""
    out = []
    for l in lines_of(path):
        s = l.strip()
        if s and not s.startswith('#') and not s.startswith(';'):
            out.append(s)
    return out

def exists(p):
    return os.path.exists(p)

def mtime(p):
    try:
        return os.stat(p).st_mtime
    except Exception:
        return None

def days_ago(ts):
    return (time.time() - ts) / 86400.0

def glob_files(pattern):
    try:
        return sorted(p for p in glob.glob(pattern) if os.path.isfile(p))
    except Exception:
        return []

def short(s, n=200):
    s = str(s)
    return s if len(s) <= n else s[:n - 3] + '...'

def fmt_table(rows, headers):
    """Simple text table for evidence."""
    rows = [[str(c) for c in r] for r in rows]
    w = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            w[i] = max(w[i], min(len(c), 70))
    line = '  '.join(h.ljust(w[i]) for i, h in enumerate(headers))
    out = [line, '  '.join('-' * w[i] for i in range(len(headers)))]
    for r in rows:
        out.append('  '.join(short(c, 70).ljust(w[i]) for i, c in enumerate(r)).rstrip())
    return '\n'.join(out)

def join_or(items, none='(none)', limit=None):
    items = list(items)
    if limit is not None and len(items) > limit:
        return '\n'.join(items[:limit]) + '\n... (' + str(len(items) - limit) + ' more)'
    return '\n'.join(items) if items else none

def approved(name, approved_list):
    n = name.lower()
    return any(a.lower() in n for a in approved_list)

# ---------------------------------------------------------------- results
CHECKS = []          # (category, name, function)
RESULTS = []
_cat = ['']

def category(name):
    _cat[0] = name

def check(name):
    def deco(fn):
        CHECKS.append((_cat[0], name, fn))
        return fn
    return deco

def G(finding, out=''):
    return ('GOOD', finding, out, '', '', '')

def B(finding, out='', sev='Medium', fix='', poc=''):
    return ('BAD', finding, out, sev, fix, poc)

def N(finding, out=''):
    return ('NOT CHECKED', finding, out, '', '', '')

SEV_RANK = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}
def worst(sevs):
    sevs = [s for s in sevs if s in SEV_RANK]
    return min(sevs, key=lambda s: SEV_RANK[s]) if sevs else 'Low'

# ---------------------------------------------------------------- system facts (read once)
class Facts(object):
    pass
F = Facts()

def parse_kv_file(path):
    d = {}
    for l in lines_of(path):
        l = l.strip()
        if not l or l.startswith('#') or '=' not in l:
            continue
        k, v = l.split('=', 1)
        d[k.strip()] = v.strip().strip('"').strip("'")
    return d

def load_facts():
    osr = parse_kv_file('/etc/os-release') or parse_kv_file('/usr/lib/os-release')
    F.osr = osr
    F.os_id = osr.get('ID', '').lower()
    F.os_like = osr.get('ID_LIKE', '').lower().split()
    F.os_ver = osr.get('VERSION_ID', '')
    F.os_name = osr.get('PRETTY_NAME') or ((osr.get('NAME', 'Linux') + ' ' + F.os_ver).strip())
    ids = [F.os_id] + F.os_like
    F.is_deb = any(i in ('debian', 'ubuntu') for i in ids) or which('dpkg') is not None and not which('rpm')
    F.is_rpm = any(i in ('rhel', 'fedora', 'centos', 'suse', 'opensuse', 'sles', 'amzn', 'ol', 'rocky', 'almalinux') for i in ids) or (which('rpm') is not None and not F.is_deb)
    F.is_rhel = any(i in ('rhel', 'fedora', 'centos', 'rocky', 'almalinux', 'amzn', 'ol') for i in ids)
    F.is_suse = any('suse' in i or i == 'sles' for i in ids)
    F.is_arch = any(i in ('arch', 'manjaro') for i in ids)
    F.kernel = os.uname().release
    F.arch = os.uname().machine
    F.hostname = socket.gethostname() or 'linux-host'
    F.systemd = os.path.isdir('/run/systemd/system')
    F.boot_ts = None
    try:
        F.uptime_days = float(read('/proc/uptime').split()[0]) / 86400.0
    except Exception:
        F.uptime_days = 0.0
    # virtual / container
    F.virt = ''
    F.container = ''
    if which('systemd-detect-virt'):
        rc, o = run(['systemd-detect-virt'], 10)
        o = o.strip()
        if o and o != 'none' and rc in (0,):
            F.virt = o
        rc, o = run(['systemd-detect-virt', '--container'], 10)
        o = o.strip()
        if o and o != 'none' and rc == 0:
            F.container = o
    if not F.container and (exists('/.dockerenv') or exists('/run/.containerenv')):
        F.container = 'docker/podman'
    dmi = ' '.join(read('/sys/class/dmi/id/' + n).strip() for n in ('sys_vendor', 'product_name', 'bios_vendor'))
    if not F.virt and re.search(r'VMware|VirtualBox|KVM|QEMU|Bochs|Xen|Hyper-V|Virtual Machine|Amazon EC2|Google Compute|OpenStack|innotek|Parallels', dmi, re.I):
        F.virt = 'vm'
    F.is_vm = bool(F.virt) or bool(F.container)
    F.is_laptop = bool(glob.glob('/sys/class/power_supply/BAT*'))
    # desktop (graphical) or server
    gui = False
    if F.systemd:
        rc, o = run(['systemctl', 'get-default'], 10)
        if 'graphical' in o:
            gui = True
    if exists('/etc/systemd/system/display-manager.service'):
        gui = True
    F.has_gui = gui
    F.role = 'desktop/laptop' if gui else 'server'
    # device model
    vend = read('/sys/class/dmi/id/sys_vendor').strip()
    prod = read('/sys/class/dmi/id/product_name').strip()
    model = (vend + ' ' + prod).strip()
    if (not prod) or re.search(r'O\.E\.M|System Product Name|Default string|To be filled|Not Applicable|System Version', model, re.I):
        model = (read('/sys/class/dmi/id/board_vendor').strip() + ' ' + read('/sys/class/dmi/id/board_name').strip()).strip()
    pi = read('/proc/device-tree/model').strip('\x00 \n')
    if pi:
        model = pi
    F.model = model or '-'

def get_ips():
    ips = []
    if which('ip'):
        rc, o = run(['ip', '-4', '-o', 'addr', 'show', 'scope', 'global'], 10)
        for l in o.splitlines():
            m = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', l)
            if m:
                ips.append(m.group(1))
    if not ips and which('hostname'):
        rc, o = run(['hostname', '-I'], 10)
        ips = [x for x in o.split() if re.match(r'^\d+\.\d+\.\d+\.\d+$', x)]
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(('10.255.255.255', 1))
            ips = [s.getsockname()[0]]
            s.close()
        except Exception:
            pass
    ips = [i for i in dict.fromkeys(ips) if not i.startswith('127.') and not i.startswith('169.254.')]
    return ips

# ---------------------------------------------------------------- users / groups / shadow
NOLOGIN = ('/sbin/nologin', '/usr/sbin/nologin', '/bin/false', '/usr/bin/false', '/sbin/halt', '/sbin/shutdown', '/bin/sync', '')

def get_users():
    if hasattr(F, '_users'):
        return F._users
    uid_min = 1000
    for l in active_lines('/etc/login.defs'):
        m = re.match(r'UID_MIN\s+(\d+)', l)
        if m:
            uid_min = int(m.group(1))
    users = []
    for p in pwd.getpwall():
        users.append({'name': p.pw_name, 'uid': p.pw_uid, 'gid': p.pw_gid, 'home': p.pw_dir, 'shell': p.pw_shell,
                      'login': (p.pw_shell not in NOLOGIN), 'human': (uid_min <= p.pw_uid < 60000)})
    F._users = users
    F.uid_min = uid_min
    return users

def human_users():
    return [u for u in get_users() if u['human'] and u['login']]

def user_homes(include_root=True):
    homes = []
    for u in get_users():
        if (u['human'] or (include_root and u['name'] == 'root')) and u['home'] and os.path.isdir(u['home']):
            homes.append((u['name'], u['home']))
    return homes

def get_shadow():
    """Returns dict name -> hash field (hashes are NEVER printed anywhere)."""
    d = {}
    txt = read('/etc/shadow', None)
    if txt is None:
        return None
    for l in txt.splitlines():
        p = l.split(':')
        if len(p) >= 2:
            d[p[0]] = p[1]
    return d

def group_members(name):
    try:
        g = grp.getgrnam(name)
        mem = set(g.gr_mem)
        for u in get_users():
            if u['gid'] == g.gr_gid:
                mem.add(u['name'])
        return sorted(mem)
    except KeyError:
        return []

# ---------------------------------------------------------------- packages
def get_packages():
    """dict name -> version for installed packages (deb / rpm / pacman / apk)."""
    if hasattr(F, '_pkgs'):
        return F._pkgs
    pk = {}
    if which('dpkg-query'):
        rc, o = run(['dpkg-query', '-W', '-f', '${Package} ${Version} ${Status}\n'], 60)
        for l in o.splitlines():
            p = l.split(' ', 2)
            if len(p) == 3 and p[2].endswith('installed') and 'not-installed' not in p[2] and 'config-files' not in p[2]:
                pk[p[0]] = p[1]
    elif which('rpm'):
        rc, o = run(['rpm', '-qa', '--qf', '%{NAME} %{VERSION}-%{RELEASE}\n'], 90)
        for l in o.splitlines():
            p = l.split(' ', 1)
            if len(p) == 2:
                pk[p[0]] = p[1]
    elif which('pacman'):
        rc, o = run(['pacman', '-Q'], 60)
        for l in o.splitlines():
            p = l.split(' ', 1)
            if len(p) == 2:
                pk[p[0]] = p[1]
    elif which('apk'):
        rc, o = run(['apk', 'info', '-v'], 60)
        for l in o.splitlines():
            m = re.match(r'(.+?)-(\d[^-]*-r\d+)$', l.strip())
            if m:
                pk[m.group(1)] = m.group(2)
    # snap and flatpak apps (names only)
    extra = {}
    if which('snap'):
        rc, o = run(['snap', 'list'], 30)
        for l in o.splitlines()[1:]:
            p = l.split()
            if len(p) >= 2:
                extra['snap:' + p[0]] = p[1]
    if which('flatpak'):
        rc, o = run(['flatpak', 'list', '--columns=application,version'], 30)
        for l in o.splitlines():
            p = l.split('\t')
            if p and p[0].strip():
                extra['flatpak:' + p[0].strip()] = (p[1].strip() if len(p) > 1 else '')
    F._pkgs = pk
    F._extra_pkgs = extra
    return pk

def all_software_names():
    get_packages()
    return list(F._pkgs.keys()) + list(F._extra_pkgs.keys())

def pkg_match(pattern):
    """Installed package names matching a regex."""
    rx = re.compile(pattern, re.I)
    return sorted(n for n in all_software_names() if rx.search(n))

# ---------------------------------------------------------------- systemd services / processes
def unit_files():
    if hasattr(F, '_units'):
        return F._units
    d = {}
    if F.systemd and which('systemctl'):
        rc, o = run(['systemctl', 'list-unit-files', '--no-legend', '--no-pager', '--type=service,socket,timer'], 30)
        for l in o.splitlines():
            p = l.split()
            if len(p) >= 2:
                d[p[0]] = p[1]
    F._units = d
    return d

def running_units():
    if hasattr(F, '_running'):
        return F._running
    s = set()
    if F.systemd and which('systemctl'):
        rc, o = run(['systemctl', 'list-units', '--no-legend', '--no-pager', '--plain', '--state=active', '--type=service,socket,timer'], 30)
        for l in o.splitlines():
            p = l.split()
            if p:
                s.add(p[0])
    F._running = s
    return s

def unit_present(pattern):
    rx = re.compile(pattern, re.I)
    return sorted(u for u in unit_files() if rx.search(u))

def unit_running(pattern):
    rx = re.compile(pattern, re.I)
    return sorted(u for u in running_units() if rx.search(u))

def get_procs():
    if hasattr(F, '_procs'):
        return F._procs
    procs = []
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        base = '/proc/' + pid
        try:
            comm = read(base + '/comm').strip()
            try:
                cmd = open(base + '/cmdline', 'rb').read().replace(b'\x00', b' ').decode('utf-8', 'replace').strip()
            except Exception:
                cmd = ''
            try:
                exe = os.readlink(base + '/exe')
            except Exception:
                exe = ''
            uid = os.stat(base).st_uid
            procs.append({'pid': int(pid), 'comm': comm, 'cmd': cmd, 'exe': exe, 'uid': uid})
        except Exception:
            continue
    F._procs = procs
    return procs

def proc_running(pattern):
    rx = re.compile(pattern, re.I)
    return [p for p in get_procs() if rx.search(p['comm']) or (p['exe'] and rx.search(os.path.basename(p['exe'])))]

# ---------------------------------------------------------------- network sockets (read from /proc, no extra tools)
def _hex_ip(h):
    try:
        if len(h) == 8:
            return socket.inet_ntoa(bytes.fromhex(h)[::-1])
        b = bytes.fromhex(h)
        b = b''.join(b[i:i + 4][::-1] for i in range(0, 16, 4))
        return socket.inet_ntop(socket.AF_INET6, b)
    except Exception:
        return h

def _inode_owner():
    m = {}
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        d = '/proc/' + pid + '/fd'
        try:
            for fd in os.listdir(d):
                try:
                    l = os.readlink(d + '/' + fd)
                except Exception:
                    continue
                if l.startswith('socket:['):
                    m[l[8:-1]] = int(pid)
        except Exception:
            continue
    return m

def sockets():
    """All TCP/UDP sockets: dicts with proto, state, laddr, lport, raddr, rport, pid, proc."""
    if hasattr(F, '_socks'):
        return F._socks
    owner = _inode_owner()
    pname = {p['pid']: p['comm'] for p in get_procs()}
    out = []
    for proto, path in (('tcp', '/proc/net/tcp'), ('tcp6', '/proc/net/tcp6'), ('udp', '/proc/net/udp'), ('udp6', '/proc/net/udp6')):
        for l in lines_of(path)[1:]:
            p = l.split()
            if len(p) < 10:
                continue
            try:
                la, lp = p[1].split(':')
                ra, rp = p[2].split(':')
                st = p[3]
                inode = p[9]
                pid = owner.get(inode)
                out.append({'proto': proto, 'state': st, 'laddr': _hex_ip(la), 'lport': int(lp, 16),
                            'raddr': _hex_ip(ra), 'rport': int(rp, 16), 'pid': pid, 'proc': pname.get(pid, '') if pid else ''})
            except Exception:
                continue
    F._socks = out
    return out

def is_loopback(addr):
    return addr.startswith('127.') or addr in ('::1', '::ffff:127.0.0.1')

def listeners():
    res = []
    seen = set()
    for s in sockets():
        if s['proto'].startswith('tcp') and s['state'] == '0A':
            pass
        elif s['proto'].startswith('udp') and s['state'] == '07' and s['rport'] == 0:
            pass
        else:
            continue
        key = (s['proto'][:3], s['laddr'], s['lport'])
        if key in seen:
            continue
        seen.add(key)
        res.append({'proto': s['proto'][:3], 'addr': s['laddr'], 'port': s['lport'], 'proc': s['proc'], 'pid': s['pid'],
                    'external': not is_loopback(s['laddr'])})
    res.sort(key=lambda x: (x['port'], x['proto'], x['addr']))
    return res

def is_private_ip(ip):
    return bool(re.match(r'^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.|169\.254\.|::1|fe80:|fc|fd|::ffff:(10|127|192\.168)\.)', ip))

# ---------------------------------------------------------------- file system scan (one walk, used by several checks)
class FS(object):
    done = False
    truncated = False
    suid = []
    ww_files = []
    ww_dirs = []
    pw_names = []
    log4j = []

SKIP_DIRS = ('/proc', '/sys', '/dev', '/run', '/var/lib/docker', '/var/lib/containers', '/var/lib/snapd', '/var/lib/flatpak',
             '/var/lib/lxc', '/var/lib/lxd', '/var/lib/libvirt', '/var/cache', '/var/lib/apt', '/var/lib/dpkg', '/usr/share/doc',
             '/usr/share/man', '/usr/share/locale', '/usr/share/icons', '/usr/share/fonts', '/snap')
WALK_ROOTS = ['/etc', '/usr', '/opt', '/var', '/srv', '/home', '/root', '/tmp', '/boot', '/mnt', '/media']
WALK_BUDGET_SECONDS = 150
PW_NAME_RX = re.compile(r'(password|passwd|credential|login[ _-]?details)', re.I)
PW_EXT_RX = re.compile(r'\.(txt|doc|docx|xls|xlsx|csv|rtf|odt|ods|md)$', re.I)
PW_SKIP_RX = re.compile(r'(ZxcvbnData|BraveSoftware|google-chrome|chromium|microsoft-edge|vivaldi|opera|\.mozilla|\.thunderbird|/snap/|\.var/app|node_modules|site-packages|dist-packages|wordlists?|/\.config/(Code|discord|Slack|obsidian)|/\.vscode)', re.I)

def scan_fs():
    if FS.done:
        return FS
    FS.done = True
    start = time.time()
    seen_dev = {}
    count = 0
    stack = []
    for r in WALK_ROOTS:
        if os.path.isdir(r) and not os.path.islink(r):
            stack.append(r)
    ww_roots = ('/etc', '/usr', '/opt', '/boot')
    while stack:
        d = stack.pop()
        if time.time() - start > WALK_BUDGET_SECONDS:
            FS.truncated = True
            break
        try:
            it = os.scandir(d)
        except Exception:
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except Exception:
                    continue
                count += 1
                mode = st.st_mode
                p = e.path
                if stat.S_ISDIR(mode):
                    if p in SKIP_DIRS or any(p.startswith(s + '/') for s in SKIP_DIRS):
                        continue
                    base = e.name
                    if base in ('.cache', 'node_modules', '.git', '.local', '.npm', '.cargo', 'site-packages', '__pycache__') and p.startswith('/home'):
                        if base != '.local':
                            continue
                    if base == '.local' and p.startswith('/home'):
                        continue
                    # stay on the same file system as the root of this walk (skip network and virtual mounts)
                    top = next((r for r in WALK_ROOTS if p == r or p.startswith(r + '/')), '/')
                    if top not in seen_dev:
                        try:
                            seen_dev[top] = os.stat(top).st_dev
                        except Exception:
                            seen_dev[top] = st.st_dev
                    if st.st_dev != seen_dev[top] and top in ('/var', '/home', '/opt', '/srv', '/tmp'):
                        continue
                    if p.startswith(ww_roots) and (mode & 0o002) and not (mode & 0o1000):
                        if len(FS.ww_dirs) < 200:
                            FS.ww_dirs.append(p)
                    stack.append(p)
                elif stat.S_ISREG(mode):
                    if mode & 0o6000:
                        if len(FS.suid) < 2000:
                            FS.suid.append((p, mode, st.st_uid))
                    if (mode & 0o002) and p.startswith(ww_roots):
                        if len(FS.ww_files) < 200:
                            FS.ww_files.append(p)
                    n = e.name
                    if p.startswith(('/home', '/root', '/srv', '/opt', '/var/www', '/tmp', '/mnt', '/media')):
                        if PW_NAME_RX.search(n) and PW_EXT_RX.search(n) and not PW_SKIP_RX.search(p) and len(FS.pw_names) < 200:
                            FS.pw_names.append(p)
                    if n.startswith('log4j-core') and n.endswith('.jar') and len(FS.log4j) < 100:
                        FS.log4j.append(p)
    return FS

# ---------------------------------------------------------------- suspicious command patterns (used by several checks)
SUSP_RX = re.compile(
    r'(curl|wget)[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|base64\s+(-d|--decode)|/dev/tcp/|/dev/udp/|\bnc(at)?\b[^\n]*\s-(e|c)\b|'
    r'\bbash\s+-i\b|python[0-9.]*\s+-c[^\n]*socket|perl\s+-e[^\n]*socket|\bsocat\b[^\n]*exec|mkfifo[^\n]*\bnc\b|'
    r'chmod\s+\+?[0-7]*x[^\n]*(/tmp|/dev/shm|/var/tmp)|(/tmp|/dev/shm|/var/tmp)/[^\s;|&]*\.(sh|py|pl|elf)\b|xmrig|minerd|stratum\+tcp', re.I)
TEMP_PATH_RX = re.compile(r'^(/tmp|/var/tmp|/dev/shm)/')

def suspicious_text(s):
    return bool(SUSP_RX.search(s or ''))

# =============================================================================
# CHECKS
# =============================================================================
def sev_for_role(desktop, server):
    return desktop if F.has_gui else server

# ------------------------------------------------------------------ 1. System and Updates
category('System and Updates')

EOL = {
    'ubuntu': {'14.04': '2019-04-30', '16.04': '2021-04-30', '18.04': '2023-05-31', '19.10': '2020-07-17', '20.04': '2025-05-31',
               '20.10': '2021-07-22', '21.04': '2022-01-20', '21.10': '2022-07-14', '22.04': '2027-06-01', '22.10': '2023-07-20',
               '23.04': '2024-01-25', '23.10': '2024-07-11', '24.04': '2029-05-31', '24.10': '2025-07-10', '25.04': '2026-01-15',
               '25.10': '2026-07-31', '26.04': '2031-05-31'},
    'debian': {'8': '2020-06-30', '9': '2022-06-30', '10': '2024-06-30', '11': '2026-08-31', '12': '2028-06-30', '13': '2030-06-30'},
    'rhel': {'6': '2020-11-30', '7': '2024-06-30', '8': '2029-05-31', '9': '2032-05-31', '10': '2035-05-31'},
    'centos': {'6': '2020-11-30', '7': '2024-06-30', '8': '2021-12-31'},
    'centos-stream': {'8': '2024-05-31', '9': '2027-05-31', '10': '2030-12-31'},
    'fedora': {'36': '2023-05-16', '37': '2023-12-05', '38': '2024-05-21', '39': '2024-11-26', '40': '2025-05-13', '41': '2025-12-15', '42': '2026-05-13'},
    'amzn': {'2018.03': '2023-12-31', '1': '2023-12-31', '2': '2026-06-30', '2023': '2029-06-30'},
    'linuxmint': {'19': '2023-04-30', '20': '2025-04-30', '21': '2027-04-30', '22': '2029-04-30'},
}
ROLLING = ('kali', 'arch', 'manjaro', 'gentoo', 'opensuse-tumbleweed', 'endeavouros', 'void', 'parrot', 'blackarch')

def os_eol():
    """Returns (status, date_or_None, note) status: 'ok' | 'eol' | 'unknown' | 'rolling'"""
    i, v = F.os_id, F.os_ver
    major = v.split('.')[0]
    key = None
    table = None
    if i in ROLLING:
        return 'rolling', None, 'rolling release'
    if i == 'ubuntu' or ('ubuntu' in F.os_like and v in EOL['ubuntu']):
        table, key = 'ubuntu', v
    elif i in ('debian', 'raspbian') or ('debian' in F.os_like and i not in ('ubuntu', 'linuxmint') and major in EOL['debian']):
        table, key = 'debian', major
    elif i == 'linuxmint':
        table, key = 'linuxmint', major
    elif i == 'centos':
        table, key = ('centos-stream' if 'stream' in F.os_name.lower() else 'centos'), major
    elif i in ('rhel', 'rocky', 'almalinux', 'ol'):
        table, key = 'rhel', major
    elif i == 'fedora':
        table, key = 'fedora', v
    elif i == 'amzn':
        table, key = 'amzn', v if v in EOL['amzn'] else major
    if not table or key not in EOL.get(table, {}):
        return 'unknown', None, ''
    d = datetime.datetime.strptime(EOL[table][key], '%Y-%m-%d')
    return ('eol' if d < NOW else 'ok'), d, table

def extended_support():
    """Ubuntu Pro / ESM attached, or RHEL ELS."""
    for p in ('/var/lib/ubuntu-advantage/private/machine-token.json', '/etc/apt/sources.list.d/ubuntu-esm-infra.list',
              '/etc/apt/sources.list.d/ubuntu-esm-infra.sources', '/etc/apt/auth.conf.d/90ubuntu-advantage'):
        if exists(p):
            return 'Ubuntu Pro / ESM'
    if exists('/etc/pki/product/') and glob.glob('/etc/yum.repos.d/*els*'):
        return 'Extended Life Cycle Support'
    return ''

@check('Operating system version and support')
def _():
    st, d, note = os_eol()
    out = 'OS: ' + F.os_name + '\nKernel: ' + F.kernel + ' (' + F.arch + ')\nDevice: ' + F.model + ('  [virtual: ' + F.virt + ']' if F.virt else '')
    if st == 'rolling':
        return G('Rolling-release distribution (' + F.os_name + '): it has no fixed end-of-support date.', out)
    if st == 'unknown':
        return N('This distribution/version (' + F.os_name + ') is not in the support table of this script, so support could not be judged. Check the vendor website.', out)
    ds = d.strftime('%d %b %Y')
    if st == 'ok':
        return G('This OS version is still supported (standard support ends ' + ds + ').', out)
    ext = extended_support()
    if ext:
        return G('Standard support ended on ' + ds + ', but extended security updates are active (' + ext + ').', out + '\nExtended support: ' + ext)
    years = (NOW - d).days / 365.0
    sv = 'Critical' if years >= 1 else 'High'
    return B('This OS version is out of support (support ended ' + ds + '). It no longer gets normal security updates.', out, sv,
             'Upgrade to a supported release. If that is not possible now, buy extended security support (for example Ubuntu Pro, RHEL ELS).',
             'OS: ' + F.os_name + '\nSupport ended: ' + ds + '\nExtended support found: no')

def last_update_ts():
    if hasattr(F, '_last_upd'):
        return F._last_upd
    ts = None
    src = ''
    if F.is_deb:
        best = 0
        for f in glob_files('/var/log/dpkg.log*'):
            try:
                txt = gzip.open(f, 'rt', errors='replace').read() if f.endswith('.gz') else read(f)
            except Exception:
                continue
            for l in txt.splitlines():
                if ' upgrade ' in l or ' install ' in l:
                    try:
                        t = datetime.datetime.strptime(l[:19], '%Y-%m-%d %H:%M:%S').timestamp()
                        if t > best:
                            best = t
                    except Exception:
                        pass
        if best:
            ts, src = best, 'dpkg log'
    elif F.is_rpm and which('rpm'):
        rc, o = run(['rpm', '-qa', '--qf', '%{INSTALLTIME}\n'], 90)
        vals = [int(x) for x in o.split() if x.isdigit()]
        if vals:
            ts, src = float(max(vals)), 'rpm database'
    elif F.is_arch:
        ls = lines_of('/var/log/pacman.log')
        for l in reversed(ls):
            m = re.match(r'\[(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d)', l)
            if m and ('upgraded' in l or 'installed' in l):
                ts, src = datetime.datetime.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M').timestamp(), 'pacman log'
                break
    F._last_upd = (ts, src)
    return F._last_upd

@check('Package update history')
def _():
    ts, src = last_update_ts()
    if not ts:
        return N('Could not read when packages were last updated (no package log found).', 'Package manager: ' + ('apt/dpkg' if F.is_deb else 'rpm' if F.is_rpm else 'other'))
    days = int(days_ago(ts))
    out = 'Last package install/update: ' + datetime.datetime.fromtimestamp(ts).strftime('%d %b %Y %H:%M') + ' (' + str(days) + ' days ago, from ' + src + ')'
    if days > 60:
        return B('Last package update was ' + str(days) + ' days ago (more than 60 days).', out, 'High',
                 'Update the system now (apt full-upgrade / dnf upgrade) and reboot if needed. Turn on automatic security updates.', out)
    return G('Packages were updated ' + str(days) + ' days ago.', out)

CRIT_PKG_RX = re.compile(r'^(linux-(image|generic|signed)|kernel|openssl|libssl|openssh|sudo|libc6|glibc|polkit|policykit|bash|systemd|apache2|httpd|nginx|libcurl|curl|samba|php|python3|sssd|glib2?)', re.I)

@check('Pending security updates')
def _():
    ts, _src = last_update_ts()
    recent = bool(ts and days_ago(ts) <= 7)
    if F.is_deb and which('apt-get'):
        age = None
        cand = glob_files('/var/lib/apt/lists/*Packages*') + glob_files('/var/lib/apt/lists/*InRelease') + glob_files('/var/lib/apt/periodic/update-success-stamp')
        mts = [mtime(p) for p in cand if mtime(p)]
        if mts:
            age = days_ago(max(mts))
        if age is None:
            return N('The package lists are empty, so pending updates cannot be read. (Run apt update, or check the repository settings.)')
        rc, o = run(['apt-get', '-s', '-o', 'Debug::NoLocking=1', 'dist-upgrade'], 120)
        inst = [l for l in o.splitlines() if l.startswith('Inst ')]
        if rc != 0 and not inst:
            return N('apt could not simulate the upgrade.', short(o, 400))
        sec = [l for l in inst if 'security' in l.lower()]
        names = [l.split()[1] for l in sec]
        out = 'Package lists last refreshed ' + str(int(age)) + ' day(s) ago.\nPending updates: ' + str(len(inst)) + '   of which security: ' + str(len(sec)) + '\n\n' + join_or([l[:150] for l in sec], '(no pending security updates)', 25)
        if age > 14:
            return N('The package lists are ' + str(int(age)) + ' days old, so the pending list cannot be trusted. The system is not refreshing its package lists (see the automatic updates check).', out)
        if not sec:
            return G('No pending security updates (package lists are ' + str(int(age)) + ' day(s) old).', out)
        if recent and len(sec) <= 3:
            return G(str(len(sec)) + ' security update(s) are waiting, but the system was updated in the last 7 days, so this is normal timing.', out)
        crit = [n for n in names if CRIT_PKG_RX.search(n)]
        sv = 'High' if (crit or len(sec) >= 10) else 'Medium'
        return B(str(len(sec)) + ' security update(s) are waiting to be installed' + (' (including ' + ', '.join(crit[:6]) + ')' if crit else '') + '.', out, sv,
                 'Install the updates (apt update && apt full-upgrade) and reboot if a kernel or core library was updated.',
                 'Pending security updates: ' + str(len(sec)) + '\n' + join_or(names, '', 15))
    if F.is_rpm and (which('dnf') or which('yum')):
        tool = which('dnf') or which('yum')
        args = [tool, '-q', '-y']
        if not CHECK_ONLINE:
            args.append('-C')
        args += ['check-update', '--security']
        rc, o = run(args, 240)
        if rc == 100:
            pk = [l.split()[0] for l in o.splitlines() if l.strip() and not l.startswith(' ') and len(l.split()) >= 3 and not l.lower().startswith(('last metadata', 'security:', 'obsoleting'))]
            if recent and len(pk) <= 3:
                return G(str(len(pk)) + ' security update(s) waiting, but the system was updated in the last 7 days.', join_or(pk))
            crit = [n for n in pk if CRIT_PKG_RX.search(n)]
            sv = 'High' if (crit or len(pk) >= 10) else 'Medium'
            return B(str(len(pk)) + ' security update(s) are waiting to be installed' + (' (including ' + ', '.join(crit[:6]) + ')' if crit else '') + '.', join_or(pk, '', 30), sv,
                     'Install the updates (dnf upgrade --security) and reboot if a kernel or core library was updated.', 'Pending security updates: ' + str(len(pk)) + '\n' + join_or(pk, '', 15))
        if rc == 0:
            return G('No pending security updates.', short(o, 300))
        return N('The update check could not finish (no internet or repository error).', short(o, 400))
    return N('Pending-update check is not supported for this package manager (' + F.os_name + ').')

@check('Automatic security updates')
def _():
    out = []
    on = False
    if F.is_deb:
        txt = '\n'.join(read(f) for f in glob_files('/etc/apt/apt.conf.d/*'))
        m = re.findall(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', txt)
        up = bool(m) and m[-1] != '0'
        pkg = 'unattended-upgrades' in get_packages()
        out.append('unattended-upgrades package: ' + ('installed' if pkg else 'not installed'))
        out.append('APT::Periodic::Unattended-Upgrade = ' + (m[-1] if m else '(not set)'))
        on = pkg and up
    if F.is_rpm:
        pk = pkg_match(r'^(dnf-automatic|yum-cron|dnf5-plugin-automatic)')
        tm = unit_running(r'dnf-automatic|yum-cron|dnf5-automatic')
        out.append('Packages: ' + (', '.join(pk) if pk else '(none)') + '   Active timers/services: ' + (', '.join(tm) if tm else '(none)'))
        txt = read('/etc/dnf/automatic.conf')
        ap = re.search(r'^\s*apply_updates\s*=\s*(\w+)', txt, re.M)
        if ap:
            out.append('apply_updates = ' + ap.group(1))
        on = bool(pk) and bool(tm) and (not ap or ap.group(1).lower() in ('yes', 'true', '1'))
    if not (F.is_deb or F.is_rpm):
        return N('Automatic-update settings are not checked for this distribution.')
    if on:
        return G('Automatic security updates are turned on.', '\n'.join(out))
    return B('Automatic security updates are not turned on.', '\n'.join(out), 'Low',
             'Install and enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family), unless the client patches by another managed tool.', '\n'.join(out))

@check('Package repository trust')
def _():
    bad, med, ev = [], [], []
    if F.is_deb:
        files = glob_files('/etc/apt/sources.list') + glob_files('/etc/apt/sources.list.d/*')
        for f in files:
            for l in active_lines(f):
                if re.search(r'\[[^\]]*trusted=yes', l, re.I) or re.search(r'^Trusted:\s*yes', l, re.I) or re.search(r'allow-insecure=yes|allow-weak=yes', l, re.I):
                    bad.append(f + ': ' + short(l, 140))
        for f in glob_files('/etc/apt/apt.conf') + glob_files('/etc/apt/apt.conf.d/*'):
            for l in active_lines(f):
                if re.search(r'Acquire::(AllowInsecureRepositories|AllowDowngradeToInsecureRepositories)\s+"?(true|1)', l, re.I):
                    bad.append(f + ': ' + short(l, 140))
                if re.search(r'Verify-(Peer|Host)\s+"?(false|0)', l, re.I):
                    med.append(f + ': ' + short(l, 140))
        ev.append('Checked ' + str(len(files)) + ' apt source file(s).')
    if F.is_rpm:
        files = glob_files('/etc/yum.repos.d/*.repo') + glob_files('/etc/dnf/dnf.conf') + glob_files('/etc/yum.conf')
        for f in files:
            sect = ''
            en = True
            blocks = []
            cur = {'name': '', 'lines': []}
            for l in active_lines(f):
                if l.startswith('['):
                    cur = {'name': l.strip('[]'), 'lines': []}
                    blocks.append(cur)
                else:
                    cur['lines'].append(l.replace(' ', ''))
            for b in blocks:
                if 'enabled=0' in b['lines']:
                    continue
                if 'gpgcheck=0' in b['lines']:
                    bad.append(f + ' [' + b['name'] + ']: gpgcheck=0')
                if 'sslverify=0' in b['lines'] or 'sslverify=false' in b['lines']:
                    med.append(f + ' [' + b['name'] + ']: sslverify=0')
            if f.endswith(('dnf.conf', 'yum.conf')):
                tx = '\n'.join(l.replace(' ', '') for l in active_lines(f))
                if 'gpgcheck=0' in tx:
                    bad.append(f + ': gpgcheck=0 (global)')
                if 'localpkg_gpgcheck=0' in tx:
                    med.append(f + ': localpkg_gpgcheck=0')
        ev.append('Checked ' + str(len(files)) + ' repository file(s).')
    if not (F.is_deb or F.is_rpm):
        return N('Repository trust is not checked for this distribution.')
    out = '\n'.join(ev + bad + med)
    if bad:
        return B('Package signature checking is turned off for ' + str(len(bad)) + ' repository setting(s). A tampered package would install without warning.', out, 'High',
                 'Turn signature checking on (remove trusted=yes / gpgcheck=0) and import the vendor key.', '\n'.join(bad + med))
    if med:
        return B('TLS certificate checking is turned off for ' + str(len(med)) + ' repository setting(s).', out, 'Medium', 'Remove sslverify=0 / Verify-Peer false.', '\n'.join(med))
    return G('All repositories check package signatures.', out)

@check('Reboot pending and uptime')
def _():
    issues, ev, sev = [], [], 'Low'
    rb = '/var/run/reboot-required'
    if exists(rb):
        d = int(days_ago(mtime(rb) or time.time()))
        issues.append('A reboot has been waiting for ' + str(d) + ' day(s) (kernel or core library updated).')
        ev.append('Found ' + rb + ' (' + str(d) + ' days old)')
        if d > 30:
            sev = 'Medium'
    if F.is_rpm and which('rpm') and not F.container:
        rc, o = run(['rpm', '-q', 'kernel', '--qf', '%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n'], 30)
        rows = sorted((l.split(None, 1) for l in o.splitlines() if l.strip() and l.split()[0].isdigit()), key=lambda r: int(r[0]))
        if rows:
            newest = rows[-1][1].strip()
            ev.append('Running kernel: ' + F.kernel + '   newest installed: ' + newest)
            if newest != F.kernel and not F.kernel.startswith(newest):
                issues.append('The running kernel (' + F.kernel + ') is older than the newest installed kernel (' + newest + ').')
    ev.append('Uptime: ' + str(int(F.uptime_days)) + ' days')
    if F.uptime_days > 180 and not F.container:
        issues.append('The system has not been restarted for ' + str(int(F.uptime_days)) + ' days, so kernel fixes from the last months are not active.')
    if issues:
        return B(' '.join(issues), '\n'.join(ev), sev, 'Plan a reboot so the new kernel and libraries are used.', '\n'.join(ev))
    return G('No reboot is pending and the uptime is normal.', '\n'.join(ev))

# ------------------------------------------------------------------ 2. Malware Protection
category('Malware Protection')

PRODUCTS = [
    # name, package regex, unit/process regex, path list, is_av, is_edr
    ('ClamAV', r'^(clamav|clamd|clamav-daemon|clamav-freshclam)', r'clamav-daemon|clamd|freshclam|clamonacc', ['/usr/bin/clamscan', '/usr/sbin/clamd'], True, False),
    ('Sophos', r'sophos', r'sophos|sav-protect|savd|sophos-spl', ['/opt/sophos-spl', '/opt/sophos-av'], True, True),
    ('ESET', r'^(eset|esets|efs)$|^eset', r'^(esets|eset|efs)(\.|@|_|-|$)', ['/opt/eset'], True, False),
    ('Kaspersky', r'kesl|kaspersky|klnagent', r'kesl|klnagent|kaspersky', ['/opt/kaspersky'], True, True),
    ('Bitdefender', r'bitdefender|bdsec|bdscan', r'bitdefender|bdsec|epagent|bdredline', ['/opt/BitDefender-scanner', '/opt/bitdefender-security-tools'], True, True),
    ('McAfee / Trellix', r'mcafee|^mfe|trellix|^isecav', r'^mfe|mcafee|trellix|isecav', ['/opt/McAfee', '/opt/isec', '/opt/McAfee/agent'], True, True),
    ('Trend Micro', r'ds_agent|trend|tmsa|ds-agent', r'ds_agent|trend|tmsa', ['/opt/ds_agent', '/opt/TrendMicro'], True, True),
    ('Symantec / Broadcom', r'symantec|^sep$', r'symantec|^smcd|^sepd?(\.|$)', ['/opt/Symantec'], True, True),
    ('Comodo', r'comodo|cmdagent', r'cmdagent|comodo', ['/opt/COMODO'], True, False),
    ('Microsoft Defender for Endpoint', r'^mdatp', r'^mdatp|wdavdaemon', ['/opt/microsoft/mdatp'], True, True),
    ('CrowdStrike Falcon', r'falcon-sensor|falconsensor', r'falcon-sensor|falcond', ['/opt/CrowdStrike'], True, True),
    ('SentinelOne', r'sentinelagent|sentinelone', r'sentinelone|sentinelagent|sentinel-agent|^s1-', ['/opt/sentinelone'], True, True),
    ('Palo Alto Cortex XDR', r'^traps$|^cortex-?xdr|^cytool', r'^traps|traps_pmd|cortex-?xdr|cytool', ['/opt/traps'], True, True),
    ('VMware Carbon Black', r'cbagent|carbonblack|cb-psc|cbsensor|cbdefense|cbdaemon', r'cbagent|cbdaemon|carbonblack|cbsensor|cbdefense', ['/opt/carbonblack', '/var/lib/cb'], True, True),
    ('Cisco Secure Endpoint', r'ciscoampconnector|cisco-amp|ampdaemon', r'ampdaemon|cisco-amp|ciscoamp', ['/opt/cisco/amp'], True, True),
    ('Fortinet FortiClient', r'forticlient|fortishield', r'forticlient|fortishield|fctsched|fortiedr', ['/opt/forticlient', '/opt/forticlient-linux'], True, True),
    ('Elastic Endpoint / Agent', r'elastic-agent|elastic-endpoint', r'elastic-agent|elastic-endpoint', ['/opt/Elastic/Agent', '/opt/Elastic/Endpoint'], False, True),
    ('Wazuh agent', r'^wazuh-agent', r'wazuh-agent', ['/var/ossec'], False, True),
    ('OSSEC', r'^ossec-hids', r'ossec', ['/var/ossec/bin/ossec-control'], False, True),
    ('osquery', r'^osquery', r'osquery', ['/usr/bin/osqueryd'], False, True),
    ('Velociraptor', r'velociraptor', r'velociraptor', ['/usr/local/bin/velociraptor'], False, True),
    ('Sysmon for Linux', r'^sysmonforlinux|^sysmon$', r'sysmon', ['/opt/sysmon'], False, True),
    ('Falco', r'^falco\b', r'^falco(-|\.|@|$)', ['/usr/bin/falco'], False, True),
    ('CrowdSec', r'^crowdsec$', r'^crowdsec', ['/usr/bin/crowdsec'], False, False),
]

def cron_text():
    if not hasattr(F, '_cron_txt'):
        t = ''
        for f in ['/etc/crontab'] + glob_files('/etc/cron.d/*') + glob_files('/etc/cron.*/*') + glob_files('/var/spool/cron/*') + glob_files('/var/spool/cron/crontabs/*'):
            t += read(f)[:20000] + '\n'
        F._cron_txt = t
    return F._cron_txt

def detect_product(prod):
    name, prx, urx, paths, av, edr = prod
    pk = [p for p in pkg_match(prx)]
    present = bool(pk) or any(exists(p) for p in paths) or bool(unit_present(urx))
    run_units = unit_running(urx)
    procs = proc_running(urx)
    running = bool(run_units or procs)
    if name == 'ClamAV' and present and not running and re.search(r'clam(d)?scan', cron_text()):
        running = True   # scheduled scans in cron count
    return {'name': name, 'present': present, 'running': running,
            'pkgs': pk[:3], 'units': run_units[:3], 'procs': sorted(set(p['comm'] for p in procs))[:3]}

def detect_all():
    if not hasattr(F, '_prods'):
        F._prods = {p[0]: detect_product(p) for p in PRODUCTS}
    return F._prods

@check('Antivirus')
def _():
    d = detect_all()
    av_names = [p[0] for p in PRODUCTS if p[4]]
    found = [d[n] for n in av_names if d[n]['present']]
    out = join_or(['%s: %s%s' % (x['name'], 'RUNNING' if x['running'] else 'installed, NOT running', '  (' + ', '.join(x['pkgs']) + ')' if x['pkgs'] else '') for x in found], '(no antivirus or endpoint protection product found)')
    running = [x for x in found if x['running']]
    if running:
        return G('Antivirus / endpoint protection is running: ' + ', '.join(x['name'] for x in running) + '.', out)
    if found:
        return B('Antivirus is installed but not running: ' + ', '.join(x['name'] for x in found) + '.', out, 'High', 'Start and enable the antivirus service and update its signatures.', out)
    sv = sev_for_role('Medium', 'Low')
    if F.os_id in ('kali', 'parrot', 'blackarch'):
        sv = 'Low'
    return B('No antivirus or endpoint protection product was found on this ' + F.role + '.', out, sv,
             'Install a supported antivirus / endpoint protection (for example ClamAV with on-access scanning, or the client\'s EDR) if the client policy requires it.',
             'Checked packages, services, processes and install folders for ' + str(len(av_names)) + ' products: none found.')

@check('EDR and host security agent')
def _():
    d = detect_all()
    names = [p[0] for p in PRODUCTS if p[5]]
    found = [d[n] for n in names if d[n]['present']]
    out = join_or(['%s: %s' % (x['name'], 'RUNNING' if x['running'] else 'installed, NOT running') for x in found], '(none found)')
    running = [x for x in found if x['running']]
    if running:
        return G('A host security agent is running: ' + ', '.join(x['name'] for x in running) + '.', out)
    if found:
        return B('A host security agent is installed but not running: ' + ', '.join(x['name'] for x in found) + '.', out, 'Medium', 'Start the agent service and check that it reports to its console.', out)
    return B('No running EDR / host intrusion detection agent found (normal antivirus is not EDR).', out, 'Low',
             'Install and onboard an EDR / HIDS agent (Wazuh, CrowdStrike, Defender for Endpoint, etc.) if the client policy requires it.', out)

@check('Antivirus signatures (ClamAV)')
def _():
    d = detect_all().get('ClamAV')
    if not d or not d['present']:
        return G('ClamAV is not used on this system (nothing to check here).')
    dbs = glob_files('/var/lib/clamav/*.cvd') + glob_files('/var/lib/clamav/*.cld') + glob_files('/var/lib/clamav/*.cvd') + glob_files('/var/db/clamav/*.c[vl]d')
    if not dbs:
        return N('ClamAV is installed but its signature database was not found in /var/lib/clamav.')
    newest = max(mtime(p) for p in dbs)
    age = days_ago(newest)
    fr = unit_running(r'freshclam') or proc_running(r'freshclam')
    out = 'Newest signature file: ' + datetime.datetime.fromtimestamp(newest).strftime('%d %b %Y') + ' (' + str(int(age)) + ' days ago)\nfreshclam updater running: ' + ('yes' if fr else 'no')
    if age > 7:
        return B('ClamAV signatures are ' + str(int(age)) + ' days old (more than 7 days).', out, 'Medium', 'Run freshclam and enable the clamav-freshclam service so signatures update daily.', out)
    return G('ClamAV signatures are up to date (' + str(int(age)) + ' day(s) old).', out)

# ------------------------------------------------------------------ 3. Data Protection
category('Data Protection')

def _walk_lsblk(nodes, crypt, acc):
    for n in nodes:
        t = n.get('type', '')
        c = crypt or t == 'crypt'
        mps = n.get('mountpoints') or ([n.get('mountpoint')] if n.get('mountpoint') else [])
        for mp in mps:
            if mp:
                acc.append({'mp': mp, 'name': n.get('name'), 'type': t, 'fs': n.get('fstype') or '', 'crypt': c})
        _walk_lsblk(n.get('children') or [], c, acc)

@check('Disk encryption (LUKS)')
def _():
    if not which('lsblk'):
        return N('lsblk is not installed, so disk encryption could not be read.')
    rc, o = run(['lsblk', '-J', '-o', 'NAME,TYPE,FSTYPE,MOUNTPOINT'], 20)
    if rc != 0:
        rc, o = run(['lsblk', '-J'], 20)
    try:
        tree = json.loads(o)['blockdevices']
    except Exception:
        return N('Could not read the disk layout (this may be a container or a restricted system).', short(o, 300))
    acc = []
    _walk_lsblk(tree, False, acc)
    if not acc:
        return N('No mounted block devices were visible (container or restricted system).', short(o, 300))
    ecryptfs = [l for l in lines_of('/proc/mounts') if ' ecryptfs ' in l]
    root = [a for a in acc if a['mp'] == '/']
    out = fmt_table([[a['mp'], a['name'], a['type'], a['fs'], 'encrypted' if a['crypt'] else 'NOT encrypted'] for a in acc if a['mp'] not in ('[SWAP]',)], ['Mount', 'Device', 'Type', 'FS', 'LUKS'])
    if not root:
        return N('The root file system was not found in the disk list.', out)
    data = [a for a in acc if a['mp'] not in ('/', '/boot', '/boot/efi', '[SWAP]') and a['type'] in ('part', 'lvm', 'disk', 'crypt', 'md', 'raid1', 'raid0', 'raid5')
            and a['fs'] in ('ext4', 'ext3', 'xfs', 'btrfs', 'f2fs', 'ntfs', 'exfat', 'vfat', 'zfs_member') and not a['mp'].startswith(('/run', '/snap', '/var/lib/docker', '/var/snap'))]
    data_bad = [a for a in data if not a['crypt']]
    if root[0]['crypt'] and not data_bad:
        return G('The system drive is encrypted with LUKS' + (' (and the other data drives too).' if data else '.'), out)
    if root[0]['crypt'] and data_bad:
        return B('The system drive is encrypted, but these data drive(s) are not: ' + ', '.join(a['mp'] for a in data_bad) + '. If the disk is stolen, the data can be read.', out, 'Medium',
                 'Encrypt the data drives with LUKS (or encrypt the folders that hold sensitive data).', out)
    if ecryptfs:
        return G('Home folders are encrypted with eCryptfs (the system drive itself is not).', out)
    if F.container:
        return N('This is a container, so disk encryption belongs to the host.', out)
    sv = 'High' if (F.is_laptop and not F.is_vm) else ('Low' if F.is_vm else 'Medium')
    note = ' (This is a virtual machine: encryption may be done by the hypervisor or cloud, which this script cannot see.)' if F.is_vm else ''
    return B('The system drive is not encrypted with LUKS. If the device is stolen, the data can be read.' + note + ' (Third-party encryption cannot be detected by this script.)', out, sv,
             'Use LUKS full-disk encryption (best set at install time) and keep the recovery passphrase safe.', out)

@check('Secure Boot and TPM')
def _():
    if F.is_vm or F.container:
        return G('This is a virtual machine or container, so Secure Boot / TPM belong to the host.')
    if exists('/proc/device-tree/model'):
        return G('This is a board-type device (' + F.model + ') without UEFI Secure Boot, so this check does not apply.')
    uefi = os.path.isdir('/sys/firmware/efi')
    sb = None
    if uefi:
        for f in glob.glob('/sys/firmware/efi/efivars/SecureBoot-*'):
            try:
                sb = open(f, 'rb').read()[-1] == 1
            except Exception:
                pass
    tpm = bool(glob.glob('/sys/class/tpm/tpm*')) or exists('/dev/tpm0')
    out = 'Boot mode: ' + ('UEFI' if uefi else 'Legacy BIOS') + '\nSecure Boot: ' + ('on' if sb else 'off' if sb is False else 'unknown') + '\nTPM: ' + ('found' if tpm else 'not found')
    bad = []
    if not uefi:
        bad.append('The system boots in Legacy BIOS mode (no Secure Boot possible).')
    elif sb is False:
        bad.append('Secure Boot is off.')
    if not tpm:
        bad.append('No TPM was found.')
    if bad:
        return B(' '.join(bad), out, 'Low', 'Turn on Secure Boot (UEFI) and TPM in the BIOS settings if the hardware supports them.', out)
    if sb is None:
        return N('Secure Boot state could not be read.', out)
    return G('UEFI, Secure Boot and TPM are all present.', out)

@check('USB storage')
def _():
    if not REQUIRE_USB_BLOCKED:
        return G('The client allows USB storage (setting REQUIRE_USB_BLOCKED = False).')
    blocked = False
    ev = []
    for f in glob_files('/etc/modprobe.d/*.conf') + glob_files('/lib/modprobe.d/*.conf') + glob_files('/usr/lib/modprobe.d/*.conf'):
        for l in active_lines(f):
            if re.match(r'install\s+usb[-_]storage\s+(/bin/|/usr/bin/|/sbin/)?(true|false)', l):
                blocked = True
                ev.append(f + ': ' + l)
            elif re.match(r'blacklist\s+usb[-_]storage', l):
                ev.append(f + ': ' + l + '  (blacklist only stops auto-load)')
    ug = unit_running(r'usbguard') or proc_running(r'usbguard')
    if ug:
        blocked = True
        ev.append('USBGuard is running')
    loaded = exists('/sys/module/usb_storage')
    ev.append('usb_storage module loaded: ' + ('yes' if loaded else 'no'))
    if blocked or (not loaded and any('blacklist' in e for e in ev)):
        return G('USB storage is blocked by policy.', '\n'.join(ev))
    return B('USB storage is allowed.', '\n'.join(ev), 'Low', 'Block USB storage (modprobe "install usb-storage /bin/false" or USBGuard) if the client does not need it.', '\n'.join(ev))

@check('Backup tools')
def _():
    rx = (r'^(timeshift|borgbackup|borgmatic|restic|duplicity|duplicati|rsnapshot|bacula-fd|bareos-filedaemon|bareos-fd|amanda-client|backintime|deja-dup|'
          r'rdiff-backup|kopia|urbackup|snapper|veeam|acronis|commvault|cvlt|netbackup|nbclient|druva|rubrik|cohesity|nakivo|ahsay|cloudberry|bacula|zfs-auto-snapshot|sanoid|syncoid|vdp|dpsagent)')
    pk = pkg_match(rx)
    paths = [p for p in ('/opt/veeam', '/usr/openv', '/opt/acronis', '/usr/lib/Acronis', '/opt/commvault', '/opt/Cloudberry', '/etc/veeam') if exists(p)]
    units = unit_present(r'veeam|bacula|bareos|acronis|urbackup|borg|restic|rsnapshot|timeshift|duplicity|backup|commvault|netbackup|snapper')
    cron = []
    for f in glob_files('/etc/crontab') + glob_files('/etc/cron.d/*') + glob_files('/etc/cron.daily/*') + glob_files('/etc/cron.weekly/*') + glob_files('/var/spool/cron/*') + glob_files('/var/spool/cron/crontabs/*'):
        t = read(f)
        if re.search(r'\b(backup|borg|restic|rsnapshot|duplicity|rdiff-backup|mysqldump|pg_dump|bacula)\b', t, re.I) and 'dpkg' not in os.path.basename(f):
            cron.append(f)
    found = pk + paths + units + cron
    out = 'Backup software: ' + (', '.join(pk) if pk else '(none)') + '\nBackup services/timers: ' + (', '.join(units) if units else '(none)') + '\nBackup jobs in cron: ' + (', '.join(cron) if cron else '(none)')
    if found:
        return G('Backup software or backup jobs were found.', out)
    return B('No backup software or backup job was found on this system. (This script cannot see backups done by the VM host, a network tool or the cloud.)', out, 'Low',
             'Make sure a regular backup (cloud, server or external drive) exists, and test a restore.', out)

# ------------------------------------------------------------------ 4. Accounts and Access
category('Accounts and Access')

def pw_state(h):
    if h is None:
        return 'unknown'
    if h == '':
        return 'NO PASSWORD'
    if h.startswith('!') or h.startswith('*') or h == 'x':
        return 'locked'
    return 'set'

@check('Extra root (UID 0) accounts')
def _():
    zero = [u for u in get_users() if u['uid'] == 0]
    out = join_or(['%s:x:%d:%d:...:%s:%s' % (u['name'], u['uid'], u['gid'], u['home'], u['shell']) for u in zero])
    extra = [u for u in zero if u['name'] != 'root']
    if extra:
        return B('Account(s) other than root have UID 0 (full root power): ' + ', '.join(u['name'] for u in extra) + '.', out, 'Critical',
                 'Remove the extra UID 0 accounts (or give them a normal UID) unless they were created on purpose and documented.', out)
    return G('Only root has UID 0.', out)

@check('Accounts without password or with weak hash')
def _():
    sh = get_shadow()
    if sh is None:
        return N('Could not read /etc/shadow (root rights are needed).')
    rows, nopw, weak = [], [], []
    for u in get_users():
        h = sh.get(u['name'])
        if h is None:
            continue
        st = pw_state(h)
        kind = ''
        if st == 'NO PASSWORD' and u['login']:
            nopw.append(u['name'])
            kind = 'no password'
        elif st == 'set' and u['login']:
            if h.startswith('$1$'):
                kind = 'MD5 hash'
            elif not h.startswith('$') and len(h) in (13,):
                kind = 'DES hash'
            if kind:
                weak.append(u['name'] + ' (' + kind + ')')
        if kind:
            rows.append([u['name'], u['uid'], u['shell'], kind])
    out = fmt_table(rows, ['Account', 'UID', 'Shell', 'Problem']) if rows else '(none)'
    out += '\n\n(Password hashes are never printed by this script.)'
    if nopw:
        return B('Account(s) that can log in have an EMPTY password: ' + ', '.join(nopw) + '. Anyone can sign in without a password.', out, 'Critical',
                 'Set a strong password or lock the account now (passwd -l <name>).', out)
    if weak:
        return B('Account(s) use a weak old password hash: ' + ', '.join(weak) + '.', out, 'Medium',
                 'Make the users change their password after setting ENCRYPT_METHOD to SHA512 or yescrypt.', out)
    return G('No login account has an empty password or a weak hash.', out)

DEFAULT_NAMES = ('test', 'guest', 'admin', 'administrator', 'user', 'demo', 'temp', 'tmp', 'student', 'oracle', 'pi', 'ubuntu', 'vagrant', 'kali', 'ec2-user', 'centos', 'toor', 'support', 'ftpuser', 'postgres1')

@check('Local user accounts (default and system accounts)')
def _():
    sh = get_shadow()
    if sh is None:
        return N('Could not read /etc/shadow (root rights are needed).')
    uid_min = F.uid_min if hasattr(F, 'uid_min') else 1000
    get_users()
    rows, dflt, sysacct = [], [], []
    for u in get_users():
        if u['uid'] == 0 or not u['login']:
            continue
        st = pw_state(sh.get(u['name']))
        rows.append([u['name'], u['uid'], u['shell'], st])
        if u['name'].lower() in DEFAULT_NAMES and st == 'set' and u['name'] not in dflt:
            dflt.append(u['name'])
        if u['uid'] < uid_min and st == 'set' and u['name'] not in sysacct:
            sysacct.append(u['name'])
    out = fmt_table(rows, ['Account', 'UID', 'Shell', 'Password']) if rows else '(no login accounts besides root)'
    bad = []
    sv = 'Low'
    if sysacct:
        bad.append('System/service account(s) with a login shell AND a password set: ' + ', '.join(sysacct) + '.')
        sv = 'Medium'
    if dflt:
        bad.append('Account(s) with a common default name are enabled: ' + ', '.join(dflt) + '.')
    if bad:
        return B(' '.join(bad), out, sv, 'Disable accounts that are not needed (usermod -L, set shell to nologin) and use personal, named accounts with strong passwords.', out)
    return G(str(len(rows)) + ' login account(s) besides root; no default-name or service account with a password.', out)

def _sudoers_text():
    files = ['/etc/sudoers'] + glob_files('/etc/sudoers.d/*')
    items = []
    for f in files:
        if f.endswith(('~', '.dpkg-old', '.dpkg-dist', '.rpmsave', '.rpmnew')) or os.path.basename(f).startswith('README'):
            continue
        buf = ''
        for l in lines_of(f):
            s = l.strip()
            if buf:
                s = buf + ' ' + s
                buf = ''
            if s.endswith('\\'):
                buf = s[:-1].strip()
                continue
            if s and not s.startswith('#'):
                items.append((f, s))
    return items

DANGER_SUDO = r'(^|/)(vi|vim|nano|less|more|find|awk|gawk|python[0-9.]*|perl|ruby|php|node|bash|sh|dash|zsh|env|tar|zip|cp|mv|tee|dd|nmap|gdb|man|ed|ftp|ssh|scp|rsync|wget|curl|mount|chmod|chown|systemctl|journalctl|docker|socat|nc|ncat|openssl|make|xargs|time|timeout|watch)(\s|,|$)'

@check('Admin (sudo) users and sudo rules')
def _():
    admins = set()
    ev = []
    for g in ('sudo', 'wheel', 'admin'):
        m = group_members(g)
        if m:
            ev.append('Group ' + g + ': ' + ', '.join(m))
        admins.update(m)
    admins.discard('root')
    extra = [a for a in sorted(admins) if a.lower() not in [x.lower() for x in APPROVED_ADMINS]]
    issues, sevs = [], []
    if len(extra) > 2:
        issues.append(str(len(extra)) + ' users have admin (sudo) rights: ' + ', '.join(extra) + '.')
        sevs.append('Medium')
    nopw, danger = [], []
    for f, s in _sudoers_text():
        if re.match(r'(Defaults|User_Alias|Cmnd_Alias|Host_Alias|Runas_Alias)\b', s):
            if re.match(r'Defaults.*!authenticate', s):
                issues.append('sudo is set to never ask for a password (Defaults !authenticate) in ' + f + '.')
                sevs.append('High')
            continue
        if 'NOPASSWD' in s:
            who = s.split()[0]
            cmds = s.split('NOPASSWD:', 1)[1].strip() if 'NOPASSWD:' in s else s
            if who == 'root' or who == '%root':
                continue
            ev.append(os.path.basename(f) + ': ' + short(s, 130))
            if who.startswith('%'):
                mem = [x for x in group_members(who[1:]) if x != 'root']
                if not mem:
                    ev.append('   -> group ' + who[1:] + ' has no members (or does not exist), so this rule is not in use')
                    continue
                ev.append('   -> members of ' + who[1:] + ': ' + ', '.join(mem))
                who = who + ' (members: ' + ', '.join(mem[:4]) + ')'
            if re.fullmatch(r'ALL', cmds.strip()) or cmds.strip().endswith(': ALL'):
                nopw.append((who, 'ALL'))
            elif re.search(DANGER_SUDO, cmds):
                danger.append((who, cmds))
    if nopw:
        everyone = [w for w, c in nopw if w == 'ALL' or w.startswith('ALL ')]
        issues.append('sudo works WITHOUT a password for: ' + ', '.join(sorted(set(w for w, c in nopw))) + ' (all commands).')
        sevs.append('High' if everyone else 'Medium')
    if danger:
        issues.append('sudo works without a password for commands that give a root shell: ' + '; '.join(short(w + ' -> ' + c, 90) for w, c in danger[:4]) + '.')
        sevs.append('High')
    out = join_or(ev, '(no admin groups or NOPASSWD rules found)')
    if issues:
        return B(' '.join(issues), out, worst(sevs), 'Keep admin rights only for people who need them. Remove NOPASSWD rules (or limit them to one harmless command) and remove accounts that are not needed.', out)
    return G('Admin rights look limited (' + str(len(extra)) + ' admin user(s)) and no risky NOPASSWD rule was found.', out)

@check('Password policy')
def _():
    pam_pw = ''
    for f in ('/etc/pam.d/common-password', '/etc/pam.d/system-auth', '/etc/pam.d/password-auth', '/etc/pam.d/passwd'):
        pam_pw += '\n'.join(active_lines(f)) + '\n'
    pam_auth = ''
    for f in ('/etc/pam.d/common-auth', '/etc/pam.d/system-auth', '/etc/pam.d/password-auth', '/etc/pam.d/login', '/etc/pam.d/sshd'):
        pam_auth += '\n'.join(active_lines(f)) + '\n'
    qual = re.search(r'pam_(pwquality|cracklib|passwdqc)\.so', pam_pw)
    minlen = None
    for f in ['/etc/security/pwquality.conf'] + glob_files('/etc/security/pwquality.conf.d/*.conf'):
        for l in active_lines(f):
            m = re.match(r'minlen\s*=\s*(\d+)', l)
            if m:
                minlen = int(m.group(1))
    m = re.search(r'pam_(pwquality|cracklib)\.so[^\n]*\bminlen=(\d+)', pam_pw)
    if m:
        minlen = int(m.group(2))
    m = re.search(r'pam_passwdqc\.so[^\n]*\bmin=([\w,]+)', pam_pw)
    if m:
        nums = [int(x) for x in m.group(1).split(',') if x.isdigit()]
        if nums:
            minlen = min(nums)
    if qual and minlen is None and qual.group(1) in ('pwquality', 'cracklib'):
        minlen = 8
    lock = re.search(r'pam_(faillock|tally2|tally)\.so', pam_auth)
    guard = unit_running(r'fail2ban|sshguard|crowdsec') or proc_running(r'^(fail2ban|sshguard|crowdsec)')
    ld = {}
    for l in active_lines('/etc/login.defs'):
        p = l.split(None, 1)
        if len(p) == 2 and p[0] in ('PASS_MAX_DAYS', 'PASS_MIN_DAYS', 'PASS_WARN_AGE', 'ENCRYPT_METHOD', 'PASS_MIN_LEN'):
            ld[p[0]] = p[1].strip()
    out = ('Password quality module: ' + (qual.group(0) if qual else '(none found in PAM)') + '\nMinimum length enforced: ' + (str(minlen) if minlen else '(not set)') +
           '\nAccount lockout (faillock/tally): ' + (lock.group(0) if lock else '(none)') + '\nBrute-force blocker (fail2ban etc.): ' + (', '.join(guard) if guard else '(none)') +
           '\n/etc/login.defs: ' + (', '.join(k + '=' + v for k, v in sorted(ld.items())) if ld else '(no values)'))
    bad, sev = [], 'Low'
    if not qual:
        bad.append('No password quality module (pwquality / cracklib / passwdqc) is active in PAM, so weak passwords are accepted.')
        sev = 'Medium'
    elif minlen is not None and minlen < 8:
        bad.append('The minimum password length is only ' + str(minlen) + '.')
        sev = 'Medium'
    if ld.get('ENCRYPT_METHOD', '').upper() in ('DES', 'MD5'):
        bad.append('New passwords are stored with a weak method (' + ld['ENCRYPT_METHOD'] + ').')
        sev = 'Medium'
    if not lock and not guard:
        bad.append('No account lockout or brute-force blocker (faillock, fail2ban, sshguard) was found.')
    if bad:
        return B(' '.join(bad), out, sev, 'Set minimum length 8+ (12+ is better) with pwquality, lock accounts after 5-10 wrong tries (pam_faillock) or use fail2ban.', out)
    return G('Password length, quality and lockout settings are in place.', out)

def _dconf_read(user, home, key):
    if not which('dconf'):
        return None
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return None
    env = dict(os.environ)
    env.update({'HOME': home, 'XDG_CONFIG_HOME': home + '/.config', 'USER': user, 'LOGNAME': user})
    def drop():
        if os.geteuid() == 0:
            os.setgid(pw.pw_gid)
            os.setgroups([])
            os.setuid(pw.pw_uid)
    try:
        p = subprocess.run(['dconf', 'read', key], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
                           timeout=10, stdin=subprocess.DEVNULL, env=env, preexec_fn=drop, cwd='/')
    except Exception:
        return None
    return p.stdout.strip() if p.returncode == 0 else None

@check('Screen lock (inactivity)')
def _():
    if not F.has_gui:
        return G('This system has no desktop (server), so a screen lock does not apply.')
    hu = [(u['name'], u['home']) for u in human_users() if os.path.isdir(u['home'])]
    if not hu:
        return G('No desktop user account was found.')
    ev, bad = [], []
    unknown = False
    for name, home in hu:
        lock = idle = None
        kde = read(home + '/.config/kscreenlockerrc')
        if kde:
            m = re.search(r'^Autolock\s*=\s*(\w+)', kde, re.M)
            ev.append(name + ': KDE Autolock = ' + (m.group(1) if m else '(default on)'))
            if m and m.group(1).lower() == 'false':
                bad.append(name + ': KDE automatic screen lock is off')
            continue
        l = _dconf_read(name, home, '/org/gnome/desktop/screensaver/lock-enabled')
        i = _dconf_read(name, home, '/org/gnome/desktop/session/idle-delay')
        if l is None and i is None and not exists(home + '/.config/dconf/user'):
            ev.append(name + ': no personal screen-lock setting (desktop default is used)')
            continue
        m = re.search(r'(\d+)\s*$', i or '')
        idle = int(m.group(1)) if m else None
        lock = (l.lower() == 'true') if l in ('true', 'false') else None
        ev.append(name + ': lock-enabled = ' + (l or '(default true)') + ', idle-delay = ' + (str(idle) if idle is not None else '(default 300 s)'))
        if lock is False:
            bad.append(name + ': screen lock is turned off')
        elif idle == 0:
            bad.append(name + ': the screen never goes idle (idle-delay = 0), so it never locks')
        elif idle is not None and idle > 900:
            bad.append(name + ': the screen locks only after ' + str(idle // 60) + ' minutes')
    if bad:
        return B('No auto-lock within 15 minutes: ' + '; '.join(bad) + '.', '\n'.join(ev), 'Low', 'Set a screen lock after 15 minutes or less (GNOME: Settings > Privacy > Screen Lock) or by dconf policy.', '\n'.join(ev))
    if not ev:
        return N('The desktop screen-lock settings could not be read.')
    return G('No user has the screen lock turned off.', '\n'.join(ev))

@check('Auto-login and guest session')
def _():
    ev, bad = [], []
    for f in ['/etc/gdm3/custom.conf', '/etc/gdm/custom.conf', '/etc/gdm3/daemon.conf']:
        t = read(f)
        m = re.search(r'^\s*AutomaticLogin(Enable)?\s*=\s*(\w+)', t, re.M | re.I)
        for l in active_lines(f):
            if re.match(r'AutomaticLoginEnable\s*=\s*(true|1|yes)', l, re.I):
                bad.append('GDM automatic login is on (' + f + ')')
                ev.append(f + ': ' + l)
    for f in ['/etc/lightdm/lightdm.conf'] + glob_files('/etc/lightdm/lightdm.conf.d/*'):
        for l in active_lines(f):
            if re.match(r'autologin-user\s*=\s*\S+', l):
                bad.append('LightDM automatic login is on (' + f + ')')
                ev.append(f + ': ' + l)
            if re.match(r'allow-guest\s*=\s*true', l, re.I):
                bad.append('LightDM guest session is allowed (' + f + ')')
                ev.append(f + ': ' + l)
    sddm = ['/etc/sddm.conf'] + glob_files('/etc/sddm.conf.d/*')
    for f in sddm:
        sect = ''
        for l in active_lines(f):
            if l.startswith('['):
                sect = l.lower()
            elif sect == '[autologin]' and re.match(r'User\s*=\s*\S+', l):
                bad.append('SDDM automatic login is on (' + f + ')')
                ev.append(f + ': ' + l)
    for f in glob_files('/etc/systemd/system/getty@*.service.d/*.conf') + glob_files('/etc/systemd/system/*/autologin*.conf'):
        if re.search(r'--autologin', read(f)):
            bad.append('Console automatic login is on (' + f + ')')
            ev.append(f)
    if bad:
        return B('; '.join(bad) + '. Anyone who can reach the keyboard gets a logged-in session.', '\n'.join(ev), 'Medium', 'Turn off automatic login. (If this is a kiosk PC on purpose, note it as an accepted risk.)', '\n'.join(ev))
    return G('No automatic login or guest session was found.', '(display manager and console settings checked)')

@check('Sensitive file permissions')
def _():
    bad, ev, sevs = [], [], []
    def st(p):
        try:
            return os.stat(p)
        except Exception:
            return None
    def grpname(gid):
        try:
            return grp.getgrgid(gid).gr_name
        except Exception:
            return str(gid)
    def line(p, s):
        try:
            own = pwd.getpwuid(s.st_uid).pw_name
        except Exception:
            own = str(s.st_uid)
        return '%s  %s  %s:%s' % (oct(stat.S_IMODE(s.st_mode)), p, own, grpname(s.st_gid))
    for p in ('/etc/shadow', '/etc/gshadow', '/etc/shadow-', '/etc/gshadow-'):
        s = st(p)
        if not s:
            continue
        ev.append(line(p, s))
        m = stat.S_IMODE(s.st_mode)
        if m & 0o007:
            bad.append(p + ' can be read or changed by every user (' + oct(m) + ')'); sevs.append('Critical')
        elif m & 0o020:
            bad.append(p + ' is group-writable (' + oct(m) + ')'); sevs.append('High')
        elif (m & 0o040) and grpname(s.st_gid) not in ('shadow', 'root'):
            bad.append(p + ' is readable by group ' + grpname(s.st_gid) + ' (' + oct(m) + ')'); sevs.append('High')
    for p in ['/etc/passwd', '/etc/group', '/etc/sudoers'] + glob_files('/etc/sudoers.d/*'):
        s = st(p)
        if not s:
            continue
        ev.append(line(p, s))
        m = stat.S_IMODE(s.st_mode)
        if m & 0o022:
            bad.append(p + ' can be changed by non-root users (' + oct(m) + ')'); sevs.append('Critical')
        elif s.st_uid != 0:
            bad.append(p + ' is not owned by root'); sevs.append('High')
    for p in glob_files('/etc/ssh/ssh_host_*_key'):
        s = st(p)
        if not s:
            continue
        ev.append(line(p, s))
        m = stat.S_IMODE(s.st_mode)
        if (m & 0o007) or ((m & 0o040) and grpname(s.st_gid) not in ('ssh_keys', 'root')):
            bad.append(p + ' (SSH private host key) is readable by others (' + oct(m) + ')'); sevs.append('High')
    s = st('/root')
    if s:
        ev.append(line('/root', s))
        if stat.S_IMODE(s.st_mode) & 0o007:
            bad.append('/root (root home folder) is open to all users (' + oct(stat.S_IMODE(s.st_mode)) + ')'); sevs.append('Medium')
    if bad:
        return B('; '.join(bad) + '.', '\n'.join(ev), worst(sevs), 'Fix the permissions (for example chmod 640 /etc/shadow, chmod 600 SSH host keys, chmod 700 /root) and find out why they were changed.', '\n'.join(bad))
    return G('Password files, sudoers, SSH host keys and /root have safe permissions.', '\n'.join(ev))

# ------------------------------------------------------------------ 5. Network and Services
category('Network and Services')

RISKY_PORTS = {21: 'FTP', 23: 'Telnet', 69: 'TFTP', 139: 'NetBIOS', 445: 'SMB', 512: 'rexec', 513: 'rlogin', 514: 'rsh', 1433: 'MSSQL', 1521: 'Oracle',
               2049: 'NFS', 2375: 'Docker API (no TLS)', 3306: 'MySQL/MariaDB', 3389: 'RDP', 5432: 'PostgreSQL', 5800: 'VNC-web', 5900: 'VNC', 5901: 'VNC',
               5902: 'VNC', 5903: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB'}

def ext_listeners(proto=None):
    return [l for l in listeners() if l['external'] and (proto is None or l['proto'] == proto)]

def fw_state():
    """Look at ufw, firewalld, nftables, iptables, csf. Returns (engines list of (name, active, detail), undetermined)."""
    if hasattr(F, '_fw'):
        return F._fw
    eng, undet = [], False
    if which('ufw'):
        rc, o = run(['ufw', 'status'], 20)
        if rc == 0 and o.strip():
            eng.append(('ufw', 'Status: active' in o, o.strip().splitlines()[0]))
        else:
            conf = read('/etc/ufw/ufw.conf')
            on = bool(re.search(r'^\s*ENABLED\s*=\s*yes', conf, re.M | re.I))
            eng.append(('ufw', on, 'config file says ENABLED=' + ('yes' if on else 'no')))
    if unit_running(r'^firewalld') or (which('firewall-cmd') and 'running' in run(['firewall-cmd', '--state'], 10)[1]):
        eng.append(('firewalld', True, 'running'))
    elif which('firewall-cmd'):
        eng.append(('firewalld', False, 'installed but not running'))
    if which('nft'):
        rc, o = run(['nft', 'list', 'ruleset'], 20)
        if rc == 0:
            on = False
            for blk in re.findall(r'chain\s+\S+\s*\{(.*?)\n\t\}', o, re.S):
                if 'hook input' in blk and (re.search(r'policy\s+drop', blk) or re.search(r'\b(drop|reject)\b', blk)):
                    on = True
            eng.append(('nftables', on, ('input chain drops traffic' if on else 'no dropping input rules') + ' (' + str(len(o.splitlines())) + ' lines of rules)'))
        else:
            undet = True
    if which('iptables'):
        rc, o = run(['iptables', '-S'], 20)
        if rc == 0:
            on = bool(re.search(r'^-P INPUT (DROP|REJECT)', o, re.M))
            for l in o.splitlines():
                if re.search(r'-j (DROP|REJECT)', l) and not re.match(r'-A (DOCKER|KUBE|CNI|cali-|FLANNEL|LIBVIRT|FORWARD|br-)', l):
                    on = True
            eng.append(('iptables', on, 'INPUT policy ' + (re.search(r'^-P INPUT (\w+)', o, re.M).group(1) if re.search(r'^-P INPUT (\w+)', o, re.M) else '?') + ', ' + str(len(o.splitlines())) + ' rule lines'))
        else:
            undet = True
    if exists('/etc/csf/csf.conf'):
        on = bool(re.search(r'^TESTING\s*=\s*"0"', read('/etc/csf/csf.conf'), re.M))
        eng.append(('csf', on, 'ConfigServer Firewall ' + ('active' if on else 'in testing mode')))
    if unit_running(r'shorewall'):
        eng.append(('shorewall', True, 'running'))
    F._fw = (eng, undet)
    return F._fw

@check('Firewall')
def _():
    if F.container:
        return N('This is a container; the firewall belongs to the host.')
    eng, undet = fw_state()
    out = join_or(['%s: %s (%s)' % (n, 'ACTIVE' if a else 'not active', d) for n, a, d in eng], '(no firewall tool found: ufw, firewalld, nftables, iptables, csf)')
    if any(a for n, a, d in eng):
        return G('A host firewall is active (' + ', '.join(n for n, a, d in eng if a) + ').', out)
    if undet and not eng:
        return N('The firewall rules could not be read.', out)
    tcp = [l for l in ext_listeners('tcp')]
    sv = 'High' if tcp else 'Medium'
    why = (str(len(tcp)) + ' network service(s) are listening and reachable from the network') if tcp else 'no service is reachable from the network right now'
    return B('No active host firewall was found (' + why + ').', out + '\n\nTCP ports reachable from the network: ' + (', '.join(sorted(set(str(l['port']) for l in tcp))) if tcp else '(none)'), sv,
             'Turn on a firewall (ufw enable / firewalld) with default deny for incoming traffic and allow only the needed ports.',
             out + '\nExternal TCP listeners: ' + (', '.join(sorted(set(str(l['port']) for l in tcp))) if tcp else '(none)'))

@check('Firewall rules (risky ports allowed)')
def _():
    eng, undet = fw_state()
    if not any(a for n, a, d in eng):
        return G('No active firewall, so there are no rules to review (see the Firewall check).')
    flagged, ev = [], []
    names = [n for n, a, d in eng if a]
    if 'ufw' in names:
        rc, o = run(['ufw', 'status', 'verbose'], 20)
        ev.append(short(o, 900))
        if re.search(r'Default:\s*allow \(incoming\)', o):
            flagged.append('ufw default policy for incoming traffic is ALLOW')
        for l in o.splitlines():
            if 'ALLOW' in l and 'Anywhere' in l and '(v6)' not in l:
                tok = l.split()[0]
                if tok == 'Anywhere':
                    flagged.append('ufw: allow everything from anywhere  [' + l.strip() + ']')
                    continue
                m = re.match(r'(\d+)(?::(\d+))?(/(tcp|udp))?$', tok)
                if m:
                    lo = int(m.group(1)); hi = int(m.group(2) or lo)
                    hit = [p for p in RISKY_PORTS if lo <= p <= hi]
                    if hit:
                        flagged.append('ufw: ' + RISKY_PORTS[hit[0]] + ' (port ' + str(hit[0]) + ') is allowed from anywhere  [' + l.strip() + ']')
    if 'firewalld' in names:
        rc, z = run(['firewall-cmd', '--get-default-zone'], 10)
        rc, o = run(['firewall-cmd', '--list-all'], 10)
        ev.append('Default zone: ' + z.strip() + '\n' + short(o, 700))
        if z.strip() == 'trusted':
            flagged.append('firewalld default zone is "trusted" (everything allowed)')
        sv = re.search(r'services:\s*(.*)', o)
        if sv:
            for s in sv.group(1).split():
                if s in ('telnet', 'ftp', 'tftp', 'vnc-server', 'ms-wbt', 'samba', 'nfs', 'mysql', 'postgresql', 'redis', 'mongodb', 'rsyncd', 'snmp'):
                    flagged.append('firewalld allows the service "' + s + '" in the active zone')
        po = re.search(r'\n\s*ports:\s*(.*)', o)
        if po:
            for tok in po.group(1).split():
                m = re.match(r'(\d+)(?:-(\d+))?/(tcp|udp)', tok)
                if m:
                    lo = int(m.group(1)); hi = int(m.group(2) or lo)
                    hit = [p for p in RISKY_PORTS if lo <= p <= hi]
                    if hit:
                        flagged.append('firewalld allows ' + RISKY_PORTS[hit[0]] + ' (port ' + str(hit[0]) + ')')
    if 'iptables' in names:
        rc, o = run(['iptables', '-S', 'INPUT'], 20)
        for l in o.splitlines():
            if l.strip() == '-A INPUT -j ACCEPT':
                flagged.append('iptables: INPUT accepts everything  [-A INPUT -j ACCEPT]')
            m = re.search(r'--dport (\d+).*-j ACCEPT', l)
            if m and int(m.group(1)) in RISKY_PORTS and '-s ' not in l:
                flagged.append('iptables: ' + RISKY_PORTS[int(m.group(1))] + ' allowed from any address  [' + l[:90] + ']')
    out = '\n\n'.join(ev) or '(rules read from: ' + ', '.join(names) + ')'
    if flagged:
        return B(str(len(flagged)) + ' firewall rule(s) are too open (everything allowed, or a risky port open to any address).', out, 'High',
                 'Delete or narrow these rules. Allow only the needed ports and only from trusted IP addresses.', '\n'.join(flagged))
    return G('No firewall rule allows everything or opens a risky port to any address.', out)

@check('Open (listening) ports')
def _():
    ls = listeners()
    if not ls:
        return N('Could not read the listening ports.')
    risky_ports = {21, 23, 69, 512, 513, 514, 5800, 5900, 5901, 5902, 5903, 6000, 6001, 6002}
    hit = [l for l in ls if l['external'] and l['port'] in risky_ports]
    out = fmt_table([[l['proto'], l['addr'], l['port'], l['proc'] or '-'] for l in ls], ['Proto', 'Address', 'Port', 'Process'])
    if hit:
        poc = '\n'.join('Port %d/%s is listening on %s (process: %s)' % (l['port'], l['proto'], l['addr'], l['proc'] or '?') for l in hit)
        return B('Risky port(s) open: ' + ', '.join(sorted(set(str(l['port']) for l in hit), key=int)) + ' (21 FTP, 23 Telnet, 69 TFTP, 512-514 r-services, 58xx/59xx VNC, 600x X11).', out, 'High',
                 'Stop the service that uses these ports, or block the ports in the firewall.', poc)
    return G('No risky ports (FTP, Telnet, TFTP, r-services, VNC, X11) are open to the network. Full port list is below for reference.', out)

# ---- Samba / NFS
def samba_sections(verbose=False):
    """Returns (sections dict, source) where sections = {name: {key: value}}"""
    cmd = ['testparm', '-s', '--suppress-prompt'] + (['-v'] if verbose else [])
    txt = ''
    src = ''
    if which('testparm'):
        rc, o = run(cmd, 30)
        if '[global]' in o:
            txt, src = o, 'testparm'
    if not txt and exists('/etc/samba/smb.conf'):
        txt = '\n'.join(l for l in lines_of('/etc/samba/smb.conf') if l.strip() and not l.strip().startswith(('#', ';')))
        src = '/etc/samba/smb.conf'
    secs, cur = {}, None
    for l in txt.splitlines():
        s = l.strip()
        if s.startswith('[') and s.endswith(']'):
            cur = s[1:-1].strip().lower()
            secs.setdefault(cur, {})
        elif '=' in s and cur is not None:
            k, v = s.split('=', 1)
            secs[cur][re.sub(r'[\s_]+', ' ', k.strip().lower())] = v.strip()
    return secs, src

def samba_present():
    return exists('/etc/samba/smb.conf') or bool(proc_running(r'^(smbd|nmbd)$'))

def samba_active():
    return bool(unit_running(r'^(smbd|smb|nmbd)\.service')) or bool(proc_running(r'^(smbd|nmbd)$')) or any(l['external'] and l['port'] in (139, 445) for l in listeners())

def nfs_active():
    return bool(proc_running(r'^nfsd$')) or bool(unit_running(r'nfs-server|nfs-kernel-server')) or any(l['external'] and l['port'] == 2049 for l in listeners())

def yes(v):
    return str(v).strip().lower() in ('yes', 'true', '1', 'on')

def nfs_exports():
    res = []
    for l in active_lines('/etc/exports') + [x for f in glob_files('/etc/exports.d/*.exports') for x in active_lines(f)]:
        p = l.split()
        if p:
            res.append((p[0], p[1:]))
    return res

@check('Shared folders (Samba and NFS)')
def _():
    shares = []
    s_on, n_on = samba_active(), nfs_active()
    if samba_present():
        secs, src = samba_sections()
        for n, d in secs.items():
            if n in ('global', 'printers', 'print$'):
                continue
            shares.append(('Samba', n, d.get('path', '?'), s_on))
    for path, clients in nfs_exports():
        shares.append(('NFS', path, ' '.join(clients), n_on))
    out = fmt_table([[a, b, c, 'ACTIVE' if on else 'configured, service not running'] for a, b, c, on in shares], ['Type', 'Share', 'Path / clients', 'State']) if shares else '(no Samba or NFS shares)'
    extra = [s for s in shares if s[3] and not approved(s[1], APPROVED_SHARES) and not approved(s[2], APPROVED_SHARES)]
    if not shares:
        return G('No Samba or NFS shares are configured.', out)
    if not any(s[3] for s in shares):
        return G('Share settings exist, but the Samba/NFS service is not running, so nothing is shared right now.', out)
    if extra:
        return B('Extra share(s) found: ' + ', '.join(s[0] + ':' + s[1] for s in extra) + '.', out, 'Medium', 'Remove shares that are not needed.', out)
    return G('All shares are on the approved list.', out)

@check('Share permissions (guest access, no_root_squash)')
def _():
    issues, sevs, ev = [], [], []
    if samba_present() and samba_active():
        secs, src = samba_sections()
        g = secs.get('global', {})
        mtg = g.get('map to guest', 'never')
        for n, d in secs.items():
            if n in ('global', 'printers', 'print$'):
                continue
            guest = yes(d.get('guest ok', d.get('public', 'no'))) or yes(d.get('guest only', 'no'))
            ro = d.get('read only', 'yes')
            rw = yes(d.get('writable', d.get('writeable', 'no'))) or (not yes(ro) and 'read only' in d)
            ev.append('Samba [%s] path=%s guest=%s writable=%s' % (n, d.get('path', '?'), 'yes' if guest else 'no', 'yes' if rw else 'no'))
            if guest and rw:
                issues.append('Samba share [' + n + '] allows GUEST users to write'); sevs.append('High')
            elif guest:
                issues.append('Samba share [' + n + '] allows guest (no password) access'); sevs.append('Medium')
            if d.get('force user', '').lower() == 'root':
                issues.append('Samba share [' + n + '] runs file access as root (force user = root)'); sevs.append('High')
    for path, clients in (nfs_exports() if nfs_active() else []):
        for c in clients:
            m = re.match(r'([^()]*)\((.*)\)', c)
            host, opts = (m.group(1), m.group(2)) if m else (c, '')
            o = opts.split(',')
            wide = host in ('', '*', '0.0.0.0/0')
            ev.append('NFS %s -> %s (%s)' % (path, host or '*', opts))
            if 'no_root_squash' in o and wide:
                issues.append('NFS export ' + path + ' has no_root_squash for ALL hosts'); sevs.append('High')
            elif 'no_root_squash' in o:
                issues.append('NFS export ' + path + ' has no_root_squash for ' + host); sevs.append('Medium')
            if wide and 'rw' in o:
                issues.append('NFS export ' + path + ' is writable by ALL hosts'); sevs.append('High')
            elif wide:
                issues.append('NFS export ' + path + ' is readable by ALL hosts'); sevs.append('Medium')
    if not ev:
        return G('No running Samba or NFS share to check.')
    if issues:
        return B('; '.join(issues) + '.', '\n'.join(ev), worst(sevs), 'Remove guest access and "*" client rules. Share only the folders that are needed, to named users or listed IP addresses, with root_squash.', '\n'.join(issues))
    return G('No share allows guest users, all hosts or no_root_squash.', '\n'.join(ev))

@check('Remote desktop (xrdp / VNC / GNOME Remote Desktop)')
def _():
    rules = [
        ('xrdp (RDP)', r'xrdp', [3389], 'Medium'),
        ('VNC server', r'^(x11vnc|Xvnc|Xtigervnc|vncserver|tightvncserver|vino-server|vncserver-x11|Xtightvnc|krfb)$', [5900, 5901, 5902, 5903, 5800], 'High'),
        ('GNOME Remote Desktop', r'^gnome-remote-de', [3389, 3390], 'Medium'),
        ('NoMachine', r'^(nxd|nxserver)$', [4000], 'Medium'),
        ('X2Go server', r'^x2gosession', [], 'Low'),
    ]
    hits, sevs, ev = [], [], []
    ls = listeners()
    for name, prx, ports, sv in rules:
        procs = [p for p in get_procs() if re.search(prx, p['comm'], re.I)]
        ext = [l for l in ls if l['external'] and l['port'] in ports and l['proto'] == 'tcp' and (not l['proc'] or re.search(prx, l['proc'], re.I) or name.startswith('xrdp'))]
        loc = [l for l in ls if (not l['external']) and l['port'] in ports and l['proto'] == 'tcp']
        if procs or ext:
            ev.append('%s: process %s, listening ports %s' % (name, ', '.join(sorted(set(p['comm'] for p in procs))) or '-', ', '.join(str(l['port']) + (' (network)' if l['external'] else ' (local only)') for l in ext + loc) or '-'))
            if ext:
                hits.append(name + ' is listening on the network (port ' + ', '.join(sorted(set(str(l['port']) for l in ext), key=int)) + ')')
                sevs.append(sv)
            elif procs and name.startswith('VNC'):
                hits.append(name + ' is running (local only)')
                sevs.append('Low')
    if hits:
        return B('; '.join(hits) + '.', '\n'.join(ev), worst(sevs), 'Turn remote desktop off unless it is needed. If needed, tunnel it through SSH or a VPN, limit who can connect and use strong passwords.', '\n'.join(ev))
    return G('No remote desktop service (xrdp, VNC, GNOME Remote Desktop, NoMachine) is exposed.', '\n'.join(ev) or '(none found)')

# ---- SSH
SSH_DEFAULTS = {'permitrootlogin': 'prohibit-password', 'passwordauthentication': 'yes', 'permitemptypasswords': 'no', 'x11forwarding': 'no',
                'maxauthtries': '6', 'logingracetime': '120', 'clientaliveinterval': '0', 'hostbasedauthentication': 'no', 'ignorerhosts': 'yes',
                'permituserenvironment': 'no', 'gatewayports': 'no', 'pubkeyauthentication': 'yes'}

def ssh_cfg():
    if hasattr(F, '_ssh'):
        return F._ssh
    cfg, src = {}, ''
    if which('sshd'):
        rc, o = run(['sshd', '-T'], 20)
        if rc == 0 and 'permitrootlogin' in o.lower():
            for l in o.splitlines():
                k, _, v = l.partition(' ')
                cfg.setdefault(k.lower(), v.strip())
            src = 'sshd -T (effective settings)'
    if not cfg:
        seen = set()
        def parse(f):
            if f in seen or not exists(f):
                return
            seen.add(f)
            for l in lines_of(f):
                s = l.strip()
                if not s or s.startswith('#'):
                    continue
                if re.match(r'Match\b', s, re.I):
                    return
                p = s.split(None, 1)
                if len(p) < 2:
                    continue
                k = p[0].lower()
                if k == 'include':
                    for pat in p[1].split():
                        pat = pat if pat.startswith('/') else '/etc/ssh/' + pat
                        for g in sorted(glob.glob(pat)):
                            parse(g)
                else:
                    cfg.setdefault(k, p[1].strip())
        parse('/etc/ssh/sshd_config')
        src = '/etc/ssh/sshd_config (file parse)' if cfg else ''
    for k, v in SSH_DEFAULTS.items():
        cfg.setdefault(k, v)
    F._ssh = (cfg, src)
    return F._ssh

def ssh_active():
    return bool(unit_running(r'^(ssh|sshd)\.(service|socket)')) or any(l['proc'] == 'sshd' for l in listeners()) or bool(proc_running(r'^sshd$'))

@check('SSH server: login settings')
def _():
    if not (which('sshd') or exists('/etc/ssh/sshd_config')):
        return G('No SSH server is installed.')
    if not ssh_active():
        return G('The SSH server is installed but not running.')
    cfg, src = ssh_cfg()
    ev = ['Source: ' + src] + ['%s = %s' % (k, cfg.get(k)) for k in ('permitrootlogin', 'passwordauthentication', 'permitemptypasswords', 'pubkeyauthentication', 'x11forwarding', 'maxauthtries', 'logingracetime', 'hostbasedauthentication', 'ignorerhosts', 'permituserenvironment', 'gatewayports')]
    ports = sorted(set(l['port'] for l in listeners() if l['proc'] == 'sshd'))
    ev.append('Listening on port(s): ' + (', '.join(map(str, ports)) if ports else '?'))
    issues, sevs = [], []
    if cfg.get('permitemptypasswords', 'no').lower() == 'yes':
        issues.append('SSH allows empty passwords (PermitEmptyPasswords yes)'); sevs.append('Critical')
    if cfg.get('permitrootlogin', '').lower() in ('yes',):
        issues.append('SSH allows root to log in with a password (PermitRootLogin yes)'); sevs.append('High')
    if cfg.get('hostbasedauthentication', 'no').lower() == 'yes':
        issues.append('SSH host-based authentication is on'); sevs.append('High')
    if cfg.get('ignorerhosts', 'yes').lower() == 'no':
        issues.append('SSH does not ignore .rhosts files (IgnoreRhosts no)'); sevs.append('High')
    if cfg.get('permituserenvironment', 'no').lower() == 'yes':
        issues.append('PermitUserEnvironment is yes (users can change the SSH environment)'); sevs.append('Medium')
    if cfg.get('gatewayports', 'no').lower() in ('yes', 'clientspecified'):
        issues.append('GatewayPorts is on (SSH tunnels can be opened to the whole network)'); sevs.append('Medium')
    if cfg.get('passwordauthentication', 'yes').lower() == 'yes':
        issues.append('SSH password login is on (only SSH keys are safer)'); sevs.append('Low')
    if cfg.get('x11forwarding', 'no').lower() == 'yes':
        issues.append('X11 forwarding is on'); sevs.append('Low')
    try:
        if int(cfg.get('maxauthtries', '6')) > 6:
            issues.append('MaxAuthTries is ' + cfg['maxauthtries'] + ' (more than 6)'); sevs.append('Low')
    except ValueError:
        pass
    if issues:
        return B('; '.join(issues) + '.', '\n'.join(ev), worst(sevs), 'Set PermitRootLogin no (or prohibit-password), PermitEmptyPasswords no, use SSH keys with PasswordAuthentication no, and limit users with AllowUsers/AllowGroups.', '\n'.join(ev))
    return G('SSH login settings are safe (no root password login, no empty passwords).', '\n'.join(ev))

@check('SSH server: crypto and session limits')
def _():
    if not (which('sshd') or exists('/etc/ssh/sshd_config')) or not ssh_active():
        return G('No running SSH server.')
    cfg, src = ssh_cfg()
    if 'ciphers' not in cfg:
        return N('The SSH crypto settings could not be read (sshd -T was not available).', 'Source: ' + src)
    weak_c = [c for c in cfg['ciphers'].split(',') if re.search(r'3des|arcfour|blowfish|cast128|rijndael|^aes\d+-cbc', c)]
    weak_m = [m for m in cfg.get('macs', '').split(',') if re.search(r'md5|sha1-96|umac-64@|^hmac-sha1$', m)]
    weak_k = [k for k in cfg.get('kexalgorithms', '').split(',') if re.search(r'group1-sha1|group14-sha1|group-exchange-sha1|^diffie-hellman-group1', k)]
    weak_h = [h for h in cfg.get('hostkeyalgorithms', '').split(',') if re.search(r'ssh-dss', h)]
    ev = ['Source: ' + src, 'ciphers: ' + cfg['ciphers'], 'macs: ' + cfg.get('macs', '?'), 'kexalgorithms: ' + cfg.get('kexalgorithms', '?'), 'clientaliveinterval = ' + cfg.get('clientaliveinterval', '0'), 'logingracetime = ' + cfg.get('logingracetime', '?')]
    issues, sevs = [], []
    if weak_c:
        issues.append('Weak SSH cipher(s) allowed: ' + ', '.join(weak_c[:5])); sevs.append('Medium')
    if weak_m:
        issues.append('Weak SSH MAC(s) allowed: ' + ', '.join(weak_m[:5])); sevs.append('Low')
    if weak_k:
        issues.append('Weak key exchange allowed: ' + ', '.join(weak_k[:4])); sevs.append('Medium')
    if weak_h:
        issues.append('Old DSA host key algorithm allowed'); sevs.append('Medium')
    try:
        if int(cfg.get('logingracetime', '120')) > 120:
            issues.append('LoginGraceTime is ' + cfg['logingracetime'] + ' seconds (more than 120)'); sevs.append('Low')
    except ValueError:
        pass
    if cfg.get('clientaliveinterval', '0') == '0':
        issues.append('No idle timeout for SSH sessions (ClientAliveInterval 0)'); sevs.append('Low')
    if issues:
        return B('; '.join(issues) + '.', '\n'.join(ev), worst(sevs), 'Use only modern algorithms (remove CBC/3DES/SHA1/MD5 entries), set ClientAliveInterval 300 and ClientAliveCountMax 2.', '\n'.join(issues))
    return G('SSH uses only modern algorithms and has session limits.', '\n'.join(ev))

@check('Samba protocol settings (SMB1)')
def _():
    if not samba_present():
        return G('Samba is not used on this system.')
    secs, src = samba_sections()          # only the settings written in the config file (defaults are not judged)
    g = secs.get('global', {})
    active = samba_active()
    ev = ['Source: ' + src + '   Samba service running: ' + ('yes' if active else 'no')] + ['%s = %s' % (k, g[k]) for k in ('server min protocol', 'client min protocol', 'ntlm auth', 'lanman auth', 'client lanman auth', 'server signing', 'client signing') if k in g]
    if len(ev) == 1:
        ev.append('(no protocol settings written in the config file: the Samba defaults are used)')
    issues, sevs = [], []
    OLD = ('CORE', 'COREPLUS', 'LANMAN1', 'LANMAN2', 'NT1')
    if active:
        smin = g.get('server min protocol', '').upper()
        if smin in OLD:
            issues.append('Samba server accepts the old SMB1 protocol (server min protocol = ' + smin + ')'); sevs.append('High')
        if yes(g.get('lanman auth', 'no')):
            issues.append('LANMAN password hashes are accepted (lanman auth = yes)'); sevs.append('High')
        if g.get('ntlm auth', '').lower() in ('yes', 'ntlmv1-permitted'):
            issues.append('Old NTLMv1 authentication is allowed (ntlm auth = ' + g['ntlm auth'] + ')'); sevs.append('Medium')
        if g.get('server signing', '').lower() in ('disabled', 'no'):
            issues.append('SMB signing is turned off (server signing = ' + g['server signing'] + ')'); sevs.append('Medium')
    cmin = g.get('client min protocol', '').upper()
    if cmin in OLD:
        issues.append('The Samba client tools are set to accept old SMB1/NT1 servers (client min protocol = ' + cmin + ')'); sevs.append('Low')
    if issues:
        return B('; '.join(issues) + '.', '\n'.join(ev), worst(sevs), 'Set server min protocol = SMB2_02 (or SMB3), ntlm auth = ntlmv2-only, lanman auth = no and server signing = mandatory after testing with the clients. Remove "client min protocol = CORE/NT1" unless an old device needs it.', '\n'.join(ev))
    return G('No old SMB1 or weak authentication setting is written in the Samba config' + ('' if active else ' (and the Samba service is not running)') + '.', '\n'.join(ev))

@check('LLMNR, mDNS and NetBIOS name services')
def _():
    ev, bad, sevs = [], [], []
    if which('resolvectl') and unit_running(r'systemd-resolved'):
        rc, o = run(['resolvectl', 'status'], 15)
        llmnr_yes = re.findall(r'LLMNR setting:\s*yes', o)
        modes = re.findall(r'LLMNR setting:\s*(\w+)', o)
        ev.append('systemd-resolved LLMNR setting(s): ' + (', '.join(sorted(set(modes))) if modes else '(not shown)'))
        if llmnr_yes:
            bad.append('LLMNR is on (systemd-resolved answers LLMNR queries, an attacker on the LAN can steal password hashes with it)'); sevs.append('Medium')
    else:
        t = '\n'.join(active_lines('/etc/systemd/resolved.conf') + [x for f in glob_files('/etc/systemd/resolved.conf.d/*.conf') for x in active_lines(f)])
        if re.search(r'^LLMNR\s*=\s*(yes|true)', t, re.M | re.I):
            bad.append('LLMNR is turned on in the resolver settings'); sevs.append('Medium')
        ev.append('systemd-resolved is not running or resolvectl is missing')
    nb = [l for l in listeners() if l['external'] and l['port'] in (137, 138) and l['proto'] == 'udp']
    if nb or unit_running(r'nmbd') or proc_running(r'^nmbd$'):
        bad.append('NetBIOS name service (nmbd) is running'); sevs.append('Medium')
        ev.append('nmbd running / UDP 137-138 open')
    av = unit_running(r'avahi-daemon') or proc_running(r'^avahi-daemon')
    if av:
        bad.append('Avahi (mDNS / Bonjour) is running and announces this PC on the network'); sevs.append('Low')
        ev.append('avahi-daemon running')
    if bad:
        return B('; '.join(bad) + '.', '\n'.join(ev), worst(sevs), 'Set LLMNR=no and MulticastDNS=no in /etc/systemd/resolved.conf, stop nmbd and avahi-daemon if they are not needed.', '\n'.join(ev))
    return G('LLMNR, NetBIOS name service and mDNS are not active.', '\n'.join(ev))

@check('Insecure legacy services (telnet, FTP, rsh, TFTP, NIS, SNMP)')
def _():
    LEG = [
        ('Telnet server', r'telnet', r'^(telnetd|in\.telnetd|telnet)$', 'High', [23]),
        ('rsh / rlogin / rexec server', r'^(rsh-server|rsh-redone-server|rlogin)$|inetutils-(rsh|rlogin)', r'^(rshd|rlogind|rexecd|in\.rshd|in\.rlogind)$', 'High', [512, 513, 514]),
        ('TFTP server', r'^(tftpd|tftpd-hpa|atftpd|tftp-server)$', r'^(in\.tftpd|tftpd|atftpd)$', 'High', [69]),
        ('FTP server', r'^(vsftpd|proftpd.*|pure-ftpd.*|ftpd|wu-ftpd)$', r'^(vsftpd|proftpd|pure-ftpd|ftpd)$', 'Medium', [21]),
        ('NIS server', r'^(ypserv)$', r'^(ypserv|ypbind)$', 'Medium', []),
        ('SNMP daemon', r'^snmpd$', r'^snmpd$', 'Low', [161]),
        ('cups-browsed', r'^cups-browsed$', r'^cups-browsed$', 'Low', [631]),
    ]
    issues, sevs, ev = [], [], []
    ls = listeners()
    for name, prx, procrx, sv, ports in LEG:
        procs = proc_running(procrx)
        socks = [l for l in ls if l['external'] and l['port'] in ports and (not l['proc'] or re.search(procrx, l['proc']))]
        if not (procs or socks):
            continue
        ev.append('%s: process %s, network ports %s' % (name, ', '.join(sorted(set(p['comm'] for p in procs))) or '-', ', '.join(sorted(set(str(l['port']) + '/' + l['proto'] for l in socks))) or '-'))
        msg = name + ' is running'
        s2 = sv
        if name == 'SNMP daemon':
            t = '\n'.join(active_lines('/etc/snmp/snmpd.conf'))
            if re.search(r'^(ro|rw)community\s+(public|private)\b|^com2sec\s+\S+\s+\S+\s+(public|private)\b', t, re.M | re.I):
                msg += ' with a DEFAULT community string (public/private)'
                s2 = 'High'
            elif re.search(r'^(ro|rw)community\s+\S+', t, re.M | re.I) and not re.search(r'^createUser', t, re.M | re.I):
                msg += ' using SNMP v1/v2c community strings (sent in clear text)'
                s2 = 'Medium'
            elif not socks:
                continue
        if name == 'FTP server' and 'vsftpd' in ' '.join(p['comm'] for p in procs):
            t = '\n'.join(active_lines('/etc/vsftpd.conf') + active_lines('/etc/vsftpd/vsftpd.conf'))
            if re.search(r'^anonymous_enable\s*=\s*YES', t, re.M | re.I):
                msg += ' and allows ANONYMOUS login'
                s2 = 'High'
            elif not re.search(r'^ssl_enable\s*=\s*YES', t, re.M | re.I):
                msg += ' without TLS (passwords travel in clear text)'
        if name == 'cups-browsed':
            if not socks:
                continue
            msg += ' and listens on the network (UDP 631)'
        issues.append(msg)
        sevs.append(s2)
    if issues:
        return B('; '.join(issues) + '.', '\n'.join(ev), worst(sevs), 'Stop and disable these services if they are not needed. Use SFTP/SSH instead of FTP/Telnet/rsh, SNMPv3 instead of v1/v2c.', '\n'.join(ev))
    return G('No Telnet, rsh, TFTP, FTP, NIS or default-SNMP service is running.', '(running processes and network ports checked)')

@check('System TLS policy (old SSL/TLS protocols)')
def _():
    ev, bad = [], []
    if exists('/etc/crypto-policies/config'):
        pol = read('/etc/crypto-policies/config').strip().split('\n')[0].strip()
        ev.append('Crypto policy: ' + pol)
        if pol.upper().startswith('LEGACY') or pol.upper().startswith('DEFAULT:SHA1') or pol.upper() == 'DEFAULT:TLS-OLD':
            bad.append('The system crypto policy is "' + pol + '", which allows old TLS 1.0/1.1 and weak algorithms')
    for f in ('/etc/ssl/openssl.cnf', '/etc/pki/tls/openssl.cnf'):
        for l in active_lines(f):
            if re.match(r'MinProtocol\s*=\s*(SSLv3|TLSv1(\.0|\.1)?)(?![.\w])', l, re.I):
                bad.append(f + ': ' + l)
                ev.append(f + ': ' + l)
            elif re.match(r'CipherString\s*=.*SECLEVEL\s*=\s*0', l, re.I):
                bad.append(f + ': ' + l)
                ev.append(f + ': ' + l)
            elif re.match(r'(MinProtocol|CipherString)\s*=', l, re.I):
                ev.append(f + ': ' + l)
    if not ev:
        return N('No system TLS policy settings were found to judge.')
    if bad:
        return B('Old protocol(s) are explicitly turned on: ' + '; '.join(bad) + '.', '\n'.join(ev), 'Medium', 'Use TLS 1.2 or higher: set MinProtocol = TLSv1.2 and remove SECLEVEL=0 (or run update-crypto-policies --set DEFAULT).', '\n'.join(bad))
    return G('No old SSL/TLS protocol is explicitly turned on.', '\n'.join(ev))

# ------------------------------------------------------------------ 6. Remote Access
category('Remote Access')

REMOTE_TOOLS = [
    ('AnyDesk', r'^anydesk', r'anydesk', ['/usr/bin/anydesk', '/etc/anydesk']),
    ('TeamViewer', r'^teamviewer', r'teamviewer', ['/opt/teamviewer', '/etc/teamviewer']),
    ('RustDesk', r'rustdesk', r'rustdesk', ['/usr/bin/rustdesk', '/usr/lib/rustdesk']),
    ('NoMachine', r'^nomachine', r'^nx(d|server)|nomachine', ['/usr/NX']),
    ('Chrome Remote Desktop', r'chrome-remote-desktop', r'chrome-remote-desktop', ['/opt/google/chrome-remote-desktop']),
    ('X2Go server', r'^x2goserver', r'x2goserver', []),
    ('Splashtop', r'splashtop', r'splashtop|srstreamer', ['/opt/splashtop-streamer']),
    ('ScreenConnect / ConnectWise Control', r'connectwise|screenconnect', r'screenconnect|connectwise', ['/opt/connectwisecontrol']),
    ('Zoho Assist', r'zoho.?assist', r'zohoassist|zoho', []),
    ('RealVNC server', r'realvnc|vncserver-x11', r'vncserver-x11|vncagent', ['/usr/bin/vncserver-x11']),
    ('VNC server (x11vnc / TigerVNC / TightVNC)', r'^(x11vnc|tightvncserver|tigervnc-standalone-server|tigervnc-scraping-server|vnc4server)$', r'x11vnc|xtigervnc|tightvnc|^xvnc', []),
    ('LogMeIn', r'logmein', r'logmein', ['/opt/logmein']),
    ('MeshCentral agent', r'meshagent|meshcentral', r'meshagent', ['/usr/local/mesh_services', '/opt/meshagent']),
    ('Atera', r'ateraagent', r'ateraagent', ['/opt/ateraagent']),
    ('NinjaOne RMM', r'ninjarmm', r'ninjarmm', ['/opt/NinjaRMMAgent']),
    ('Datto RMM', r'centrastage|datto', r'centrastage|gurucontroller', ['/usr/local/share/CentraStage']),
    ('SimpleHelp', r'simplehelp', r'simplehelp', ['/opt/SimpleHelp', '/usr/local/SimpleHelp']),
    ('BeyondTrust / Bomgar', r'bomgar|beyondtrust', r'bomgar|beyondtrust', ['/opt/bomgar']),
    ('GoTo Assist / Resolve', r'gotoassist|goto-resolve|gotoresolve', r'gotoassist|goto', ['/opt/goto']),
    ('Syncro', r'syncro', r'syncro', ['/opt/Syncro']),
]

@check('Remote access tools')
def _():
    found = []
    for name, prx, urx, paths in REMOTE_TOOLS:
        pk = pkg_match(prx)
        pa = [p for p in paths if exists(p)]
        un = unit_present(urx)
        ru = unit_running(urx)
        pr = proc_running(urx)
        if pk or pa or un or ru or pr:
            found.append({'name': name, 'pkgs': pk[:2], 'paths': pa[:2], 'running': bool(ru or pr)})
    out = join_or(['%s  [%s]  %s' % (f['name'], 'RUNNING' if f['running'] else 'installed, not running', ', '.join(f['pkgs'] + f['paths'])) for f in found], '(none found)')
    un = [f for f in found if not approved(f['name'], APPROVED_REMOTE_TOOLS)]
    if un:
        poc = '\n'.join('%s: %s' % (f['name'], 'running now' if f['running'] else 'installed (' + ', '.join(f['pkgs'] + f['paths']) + '), not running') for f in un)
        run_n = [f['name'] for f in un if f['running']]
        idle_n = [f['name'] for f in un if not f['running']]
        msg = []
        if run_n:
            msg.append('Remote access tool(s) RUNNING: ' + ', '.join(run_n))
        if idle_n:
            msg.append('Remote access tool(s) installed but not running: ' + ', '.join(idle_n))
        return B('; '.join(msg) + '.', out, 'High' if run_n else 'Low',
                 'Remove the tool if it is not approved. If approved, use strong authentication, limit who can connect, and keep it updated.', poc)
    return G('No unapproved remote access tool found.', out)

@check('Remote tool settings (AnyDesk / RustDesk)')
def _():
    out, bad = [], []
    ad = detect_all  # keep linter quiet
    anydesk = bool(pkg_match(r'^anydesk')) or exists('/etc/anydesk') or exists('/usr/bin/anydesk')
    rust = bool(pkg_match(r'rustdesk')) or exists('/usr/bin/rustdesk')
    if not anydesk and not rust:
        return G('AnyDesk and RustDesk are not installed.', '(not installed)')
    if anydesk:
        pwd_set = False
        files = ['/etc/anydesk/system.conf'] + [h + '/.anydesk/user.conf' for n, h in user_homes()] + [h + '/.anydesk/service.conf' for n, h in user_homes()]
        shown = []
        for f in files:
            if exists(f):
                for l in lines_of(f):
                    if re.match(r'\s*ad\.security\.pwd_hash\s*=', l):
                        pwd_set = True
                    if re.match(r'\s*ad\.', l) and not re.search(r'pwd|passw|hash|salt|key|token|cert|secret|id\s*=', l):
                        shown.append(os.path.basename(f) + ': ' + l.strip())
        tr = [t for t in ['/etc/anydesk/connection_trace.txt'] + [h + '/.anydesk/connection_trace.txt' for n, h in user_homes()] if exists(t)]
        last = '(no connection log found)'
        if tr:
            last = '\n'.join(lines_of(tr[0])[-15:])
        out.append('AnyDesk unattended-access password found in config: ' + ('yes' if pwd_set else 'no') + '\n\nSettings (passwords and keys hidden):\n' + join_or(shown[:25], '(no config lines read)') + '\n\nLast connections:\n' + last)
        if pwd_set:
            bad.append('An unattended-access password appears to be set in the AnyDesk config. Anyone with the AnyDesk ID and password can connect without someone accepting.')
    if rust:
        rs = False
        for f in ['/root/.config/rustdesk/RustDesk.toml', '/root/.config/rustdesk/RustDesk2.toml'] + [h + '/.config/rustdesk/RustDesk.toml' for n, h in user_homes()]:
            if re.search(r"^\s*password\s*=\s*'.+'", read(f), re.M):
                rs = True
        out.append('RustDesk permanent password set in config: ' + ('yes' if rs else 'no'))
        if rs:
            bad.append('A permanent (unattended) password is set in RustDesk.')
    if bad:
        return B(' '.join(bad), '\n\n'.join(out), 'High', 'Remove the unattended-access password, or use a strong one with an allow-list of approved IDs. Review the last connections.', '\n\n'.join(out))
    return G('No unattended-access password was found in the remote tool config. (Also verify in the tool: Settings > Security.)', '\n\n'.join(out))

# ------------------------------------------------------------------ 7. Software and Persistence
category('Software and Persistence')

RISKY_SW = r'(utorrent|bittorrent|qbittorrent|transmission|deluge|ktorrent|rtorrent|vuze|amule|frostwire|limewire|emule|flashplugin|adobe-flash|xmrig)'

@check('Installed software (risky apps)')
def _():
    names = all_software_names()
    if not names:
        return N('Could not read the installed software list.')
    pk = get_packages()
    hits = [n for n in names if re.search(RISKY_SW, n, re.I) and not approved(n, APPROVED_SOFTWARE)]
    out = join_or(['%s %s' % (n, pk.get(n, F._extra_pkgs.get(n, ''))) for n in sorted(names)][:400], '(none)')
    out = 'Installed packages: %d (plus snap/flatpak: %d)\n\n' % (len(pk), len(F._extra_pkgs)) + out
    if hits:
        return B('Risky or end-of-life software found: ' + ', '.join(sorted(hits)) + '.', out, 'Medium', 'Uninstall this software.', '\n'.join(sorted(hits)))
    return G('No torrent client, Flash or miner package is installed.', out)

def _exec_paths(cmd):
    return re.findall(r'(/[A-Za-z0-9_./+~@-]+)', cmd or '')

def _classify_cmd(cmd):
    """high / medium / low / None for an autostart or job command line."""
    if suspicious_text(cmd):
        return 'high'
    for p in _exec_paths(cmd):
        if TEMP_PATH_RX.match(p):
            return 'low' if not exists(p) else 'high'
    if re.search(r'/home/[^/\s]+/(Downloads|Public)/|/home/[^/\s]+/\.[A-Za-z0-9_-]+/[^\s]*\.(sh|py|elf|bin)\b|/root/\.[A-Za-z0-9_-]+/[^\s]*\.(sh|py|elf|bin)\b', cmd or ''):
        return 'medium'
    return None

@check('Startup programs (autostart, rc.local, user services)')
def _():
    items = []
    dirs = [('/etc/xdg/autostart', 'system')] + [(h + '/.config/autostart', n) for n, h in user_homes()]
    for d, who in dirs:
        for f in glob_files(d + '/*.desktop'):
            t = read(f)
            m = re.search(r'^Exec\s*=\s*(.+)$', t, re.M)
            if m and not re.search(r'^Hidden\s*=\s*true', t, re.M | re.I):
                items.append((who, f, m.group(1).strip()))
    for l in active_lines('/etc/rc.local'):
        if l not in ('exit 0', '#!/bin/sh', '#!/bin/bash') and not l.startswith('#!'):
            items.append(('system', '/etc/rc.local', l))
    for n, h in user_homes():
        for f in glob_files(h + '/.config/systemd/user/*.service') + glob_files(h + '/.config/systemd/user/*.timer'):
            m = re.search(r'^ExecStart\s*=\s*(.+)$', read(f), re.M)
            items.append((n, f, m.group(1).strip() if m else '(timer)'))
    rows = [[w, os.path.basename(f), short(c, 80)] for w, f, c in items]
    out = fmt_table(rows, ['Owner', 'Entry', 'Command']) if rows else '(no autostart entries found)'
    hi, me, lo, flagged = [], [], [], []
    for w, f, c in items:
        k = _classify_cmd(c)
        if k:
            (hi if k == 'high' else me if k == 'medium' else lo).append(f)
            flagged.append('%s  [%s]  %s' % (f, k.upper(), short(c, 120)))
    if hi:
        return B('Suspicious startup item(s) (download/encoded/reverse-shell command, or a program in a Temp folder): ' + ', '.join(sorted(set(os.path.basename(x) for x in hi))) + '.', out, 'High', 'Check these items. Remove them if they are not approved software.', '\n'.join(flagged))
    if me:
        return B('Startup item(s) that need a look (script in a hidden folder or in Downloads): ' + ', '.join(sorted(set(os.path.basename(x) for x in me))) + '.', out, 'Medium', 'Check these items. Remove them if they are not approved software.', '\n'.join(flagged))
    if lo:
        return B('Startup item(s) point to a Temp file that no longer exists: ' + ', '.join(sorted(set(os.path.basename(x) for x in lo))) + '.', out, 'Low', 'Remove the leftover startup entries.', '\n'.join(flagged))
    return G('No suspicious startup item found (' + str(len(items)) + ' item(s) read).', out)

def _cron_jobs():
    jobs = []
    for f in ['/etc/crontab'] + glob_files('/etc/cron.d/*'):
        for l in active_lines(f):
            if re.match(r'^[A-Za-z_]+\s*=', l):
                continue
            p = l.split(None, 6)
            if len(p) >= 7:
                jobs.append((f, p[5], p[6]))
    for d in ('/var/spool/cron', '/var/spool/cron/crontabs'):
        for f in glob_files(d + '/*'):
            u = os.path.basename(f)
            for l in active_lines(f):
                if re.match(r'^[A-Za-z_]+\s*=', l):
                    continue
                p = l.split(None, 5)
                if len(p) >= 6:
                    jobs.append((f, u, p[5]))
    for d in ('/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly'):
        for f in glob_files(d + '/*'):
            jobs.append((f, 'root', 'run-parts script ' + f))
    return jobs

@check('Cron jobs and timers')
def _():
    jobs = _cron_jobs()
    rows = [[os.path.basename(f), u, short(c, 80)] for f, u, c in jobs]
    out = fmt_table(rows, ['File', 'User', 'Command']) if rows else '(no cron jobs found)'
    if which('systemctl'):
        rc, o = run(['systemctl', 'list-timers', '--all', '--no-pager', '--no-legend'], 15)
        if o.strip():
            out += '\n\nsystemd timers:\n' + '\n'.join(short(l, 140) for l in o.splitlines()[:15])
    hi, me, lo, flagged, writable = [], [], [], [], []
    for f, u, c in jobs:
        text = c
        if c.startswith('run-parts script'):
            text = read(f)[:6000]
        k = _classify_cmd(text)
        if k:
            (hi if k == 'high' else me if k == 'medium' else lo).append(f)
            flagged.append('%s (user %s) [%s]: %s' % (f, u, k.upper(), short(c, 110)))
        if u == 'root':
            paths = [f] if c.startswith('run-parts script') else _exec_paths(c)
            for p in paths:
                try:
                    s = os.stat(p)
                    d = os.stat(os.path.dirname(p))
                except Exception:
                    continue
                if stat.S_ISREG(s.st_mode) and ((s.st_mode & 0o002) or (s.st_uid != 0 and s.st_uid < 60000 and False)):
                    writable.append(p + ' (any user can edit it, and it runs as root from ' + os.path.basename(f) + ')')
    if hi or writable:
        msg = []
        if hi:
            msg.append('Suspicious cron job(s) (download/encoded/reverse-shell command or a Temp-folder program): ' + ', '.join(sorted(set(os.path.basename(x) for x in hi))))
        if writable:
            msg.append(str(len(writable)) + ' root cron script(s) can be edited by any user: ' + ', '.join(os.path.basename(x.split(' ')[0]) for x in writable))
        return B('; '.join(msg) + '.', out, 'High', 'Check these jobs. Delete them if they are not approved, and make root cron scripts writable by root only.', '\n'.join(flagged + writable))
    if me:
        return B('Cron job(s) that need a look (script in a hidden folder or Downloads): ' + ', '.join(sorted(set(os.path.basename(x) for x in me))) + '.', out, 'Medium', 'Check these jobs. Delete them if they are not approved.', '\n'.join(flagged))
    if lo:
        return B('Cron job(s) point to a Temp file that no longer exists: ' + ', '.join(sorted(set(os.path.basename(x) for x in lo))) + '.', out, 'Low', 'Delete the leftover jobs.', '\n'.join(flagged))
    return G('No suspicious cron job found (' + str(len(jobs)) + ' job(s) read).', out)

@check('Services (unsafe paths)')
def _():
    if not F.systemd:
        return N('This system does not use systemd, so services were not checked.')
    units = unit_files()
    flagged, sevs = [], []
    uid_min = getattr(F, 'uid_min', 1000)
    dirs = ['/etc/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system', '/run/systemd/system']
    seen = set()
    n = 0
    for d in dirs:
        for f in glob_files(d + '/*.service'):
            real = os.path.realpath(f)
            if real in seen:
                continue
            seen.add(real)
            name = os.path.basename(f)
            if units.get(name, 'enabled') in ('disabled', 'masked', 'masked-runtime'):
                continue
            n += 1
            try:
                if os.stat(real).st_mode & 0o002:
                    flagged.append(name + ': the unit file itself can be edited by any user'); sevs.append('High')
            except Exception:
                pass
            for l in lines_of(real):
                m = re.match(r'\s*Exec(Start|StartPre|StartPost|Stop)\s*=\s*[-@+!:]*\s*(\S+)', l)
                if not m:
                    continue
                p = m.group(2)
                if not p.startswith('/'):
                    continue
                if re.match(r'^(/tmp|/var/tmp|/dev/shm)/', p):
                    flagged.append(name + ': runs ' + p + ' (Temp folder)'); sevs.append('High')
                    continue
                if re.match(r'^(/home|/mnt|/media|/run/user)/', p):
                    flagged.append(name + ': runs ' + p + ' (user or removable folder)'); sevs.append('Medium')
                    continue
                try:
                    s = os.stat(p)
                    ds = os.stat(os.path.dirname(p))
                except Exception:
                    continue
                if (s.st_mode & 0o002) and stat.S_ISREG(s.st_mode):
                    flagged.append(name + ': program ' + p + ' can be changed by any user'); sevs.append('High')
                elif (ds.st_mode & 0o002) and not (ds.st_mode & 0o1000):
                    flagged.append(name + ': folder of ' + p + ' can be changed by any user'); sevs.append('High')
                elif s.st_uid >= uid_min and s.st_uid < 60000:
                    flagged.append(name + ': program ' + p + ' is owned by a normal user (uid ' + str(s.st_uid) + ')'); sevs.append('Medium')
    out = 'Service unit files checked: ' + str(n) + '\n' + join_or(flagged, '(none flagged)')
    if flagged:
        return B(str(len(flagged)) + ' service(s) run a program from an unsafe place or one that normal users can change: ' + '; '.join(short(x, 90) for x in flagged[:4]) + '.', out, worst(sevs),
                 'Move the program to a root-owned folder (such as /usr/local/bin), make it writable by root only, and remove services that run from Temp or home folders.', '\n'.join(flagged))
    return G('No service runs from a Temp/home folder or from a program that normal users can change.', out)

@check('Docker and container exposure')
def _():
    dock = bool(pkg_match(r'^(docker|docker-ce|docker\.io|podman|lxd|containerd)')) or exists('/var/run/docker.sock') or exists('/run/docker.sock')
    if not dock:
        return G('Docker / LXD are not installed.')
    ev, issues, sevs = [], [], []
    sock = '/var/run/docker.sock' if exists('/var/run/docker.sock') else '/run/docker.sock'
    if exists(sock):
        m = stat.S_IMODE(os.stat(sock).st_mode)
        ev.append('Docker socket ' + sock + ' mode ' + oct(m))
        if m & 0o006:
            issues.append('The Docker socket can be used by every user (' + oct(m) + '), which is the same as root access'); sevs.append('High')
    tcp = [l for l in listeners() if l['port'] == 2375 and l['external']]
    if tcp:
        issues.append('The Docker API is open on the network WITHOUT TLS (port 2375). Anyone can take over this machine'); sevs.append('Critical')
        ev.append('Listening: ' + ', '.join(l['addr'] + ':2375' for l in tcp))
    for g in ('docker', 'lxd'):
        mem = [x for x in group_members(g) if x != 'root']
        if mem:
            ev.append('Group ' + g + ' (root-equivalent): ' + ', '.join(mem))
            issues.append('User(s) in the ' + g + ' group have root-level power: ' + ', '.join(mem)); sevs.append('Low')
    if issues:
        return B('; '.join(issues) + '.', '\n'.join(ev), worst(sevs), 'Never expose the Docker API without TLS, keep the socket root-only, and keep the docker/lxd group for admins only (or use rootless Docker).', '\n'.join(ev))
    return G('Docker is installed but the socket is private, the API is not on the network and no extra users are in the docker group.', '\n'.join(ev) or '(checked)')

# ------------------------------------------------------------------ 8. Logging
category('Logging')

@check('Logging and audit services')
def _():
    if F.container:
        return G('This is a container; logging belongs to the host.')
    rs = unit_running(r'rsyslog|syslog-ng|syslogd') or proc_running(r'^(rsyslogd|syslog-ng)$')
    jp = exists('/var/log/journal')
    jconf = '\n'.join(active_lines('/etc/systemd/journald.conf') + [x for f in glob_files('/etc/systemd/journald.conf.d/*.conf') for x in active_lines(f)])
    if re.search(r'^Storage\s*=\s*persistent', jconf, re.M | re.I):
        jp = True
    authlog = [p for p in ('/var/log/auth.log', '/var/log/secure') if exists(p)]
    aud_pkg = bool(pkg_match(r'^(auditd|audit)$'))
    aud_run = bool(unit_running(r'^auditd') or proc_running(r'^auditd$'))
    rules = None
    if aud_run and which('auditctl'):
        rc, o = run(['auditctl', '-l'], 15)
        rules = 0 if 'No rules' in o else len([l for l in o.splitlines() if l.strip()])
    out = ('syslog service (rsyslog/syslog-ng): ' + ('running' if rs else 'not running') + '\nsystemd journal stored on disk: ' + ('yes' if jp else 'no (lost at reboot)') +
           '\nAuth log file: ' + (', '.join(authlog) if authlog else '(none)') + '\nauditd: ' + ('running' if aud_run else 'installed, not running' if aud_pkg else 'not installed') +
           ('\naudit rules loaded: ' + str(rules) if rules is not None else ''))
    issues, sev = [], 'Low'
    if not (jp or authlog or rs):
        issues.append('Logs are not kept on disk (no syslog files and the journal is memory-only), so they are lost at reboot.')
        sev = 'Medium'
    if not aud_run:
        issues.append('The Linux audit daemon (auditd) is not running, so logins, sudo and file changes are not audited in detail.')
    elif rules == 0:
        issues.append('auditd is running but no audit rules are loaded.')
    if issues:
        return B(' '.join(issues), out, sev, 'Keep logs on disk (Storage=persistent), install and enable auditd with a baseline rule set, and send logs to a central server if the client has one.', out)
    return G('Logs are kept on disk and auditd is running with rules.', out)

@check('Time synchronisation (NTP)')
def _():
    if F.container:
        return G('This is a container; time sync belongs to the host.')
    svc = unit_running(r'chrony|ntpd|ntp\.service|systemd-timesyncd|openntpd|ntpsec') or proc_running(r'^(chronyd|ntpd|systemd-timesyn|openntpd)$')
    sync = None
    if which('timedatectl'):
        rc, o = run(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value'], 10)
        if rc == 0 and o.strip() in ('yes', 'no'):
            sync = o.strip() == 'yes'
    out = 'Time sync service: ' + (', '.join(svc) if svc else '(none running)') + '\nClock synchronised: ' + ('yes' if sync else 'no' if sync is False else 'unknown')
    if not svc and not sync:
        return B('No time synchronisation service is running, so the clock can drift and log times become unreliable.', out, 'Low', 'Install and enable chrony (or systemd-timesyncd) with the client\'s NTP server.', out)
    if sync is False:
        return B('The time service is running but the clock is not synchronised.', out, 'Low', 'Check that the NTP server is reachable (firewall/DNS) and that chrony / timesyncd is configured.', out)
    return G('The clock is synchronised.', out)

# ------------------------------------------------------------------ 9. Web Server
category('Web Server')

@check('Web server (Apache / nginx)')
def _():
    ws = [p for p in get_procs() if re.match(r'^(nginx|apache2|httpd|lighttpd|caddy)$', p['comm'])]
    if not ws:
        return G('No web server (Apache, nginx, lighttpd, Caddy) is running.')
    names = sorted(set(p['comm'] for p in ws))
    ports = sorted(set(l['port'] for l in listeners() if l['proc'] in names or l['port'] in (80, 443)), key=int)
    cfg = ''
    for pat in ('/etc/nginx/nginx.conf', '/etc/nginx/conf.d/*.conf', '/etc/nginx/sites-enabled/*', '/etc/apache2/apache2.conf', '/etc/apache2/conf-enabled/*.conf', '/etc/apache2/sites-enabled/*.conf', '/etc/apache2/mods-enabled/ssl.conf',
                '/etc/httpd/conf/httpd.conf', '/etc/httpd/conf.d/*.conf'):
        for f in (glob.glob(pat)):
            if os.path.isfile(f):
                cfg += '\n'.join(active_lines(f)) + '\n'
    bad, sevs = [], []
    for f in ('/var/www/html/index.html', '/var/www/html/index.nginx-debian.html', '/usr/share/nginx/html/index.html', '/usr/share/httpd/noindex/index.html'):
        t = read(f)[:4000]
        if re.search(r'Apache2 (Ubuntu|Debian) Default Page|Test Page for the (Apache|HTTP)|Welcome to nginx|HTTP Server Test Page|Welcome to CentOS', t):
            bad.append('The default web server page is still present (' + f + ')'); sevs.append('Medium')
            break
    if re.search(r'^\s*Options\b[^\n]*(?<![-\w])\+?Indexes', cfg, re.M | re.I) and not re.search(r'^\s*Options\b[^\n]*-Indexes', cfg, re.M | re.I) or re.search(r'^\s*autoindex\s+on', cfg, re.M | re.I):
        bad.append('Directory listing is on (visitors can browse folders)'); sevs.append('Medium')
    if re.search(r'ssl_protocols[^;]*\b(SSLv3|TLSv1|TLSv1\.1)\b(?!\.)', cfg) or re.search(r'SSLProtocol[^\n]*(\+SSLv3|\+TLSv1(?!\.[23])|\ball\b(?![^\n]*-TLSv1))', cfg):
        bad.append('Old TLS/SSL protocols are enabled in the web server'); sevs.append('Medium')
    https = any(p in (443, 8443) for p in ports)
    http = any(p in (80, 8080) for p in ports)
    if http and not https:
        bad.append('The web server serves only plain HTTP (no HTTPS port is open)'); sevs.append('Low')
    if 'nginx' in names and not re.search(r'server_tokens\s+off', cfg):
        bad.append('nginx shows its version number (server_tokens is not off)'); sevs.append('Low')
    m = re.search(r'^\s*ServerTokens\s+(\w+)', cfg, re.M | re.I)
    if ('apache2' in names or 'httpd' in names) and (not m or m.group(1).lower() != 'prod'):
        bad.append('Apache shows its version/OS (ServerTokens is ' + (m.group(1) if m else 'Full by default') + ', not Prod)'); sevs.append('Low')
    roots = ['/var/www', '/srv/www', '/usr/share/nginx/html']
    for r in roots:
        for dp, dn, fn in os.walk(r):
            if dp.count('/') - r.count('/') > 3:
                dn[:] = []
                continue
            for x in fn:
                if x.lower() in ('phpinfo.php', 'info.php', 'php.php', 'test.php'):
                    bad.append('A PHP info/test file is in the web folder (' + os.path.join(dp, x) + ')'); sevs.append('Medium')
            for x in dn:
                if x.lower() in ('phpmyadmin', 'adminer'):
                    bad.append('A database admin web tool is in the web folder (' + os.path.join(dp, x) + ')'); sevs.append('Medium')
    out = 'Web server process(es): ' + ', '.join(names) + '\nListening ports: ' + ', '.join(map(str, ports)) + '\n' + ('Findings:\n' + '\n'.join(bad) if bad else '(no findings)')
    if bad:
        return B('A web server is running (' + ', '.join(names) + '). ' + '; '.join(bad) + '.', out, worst(sevs),
                 'Confirm the website owner and purpose. Use HTTPS with TLS 1.2+, turn off directory browsing, hide version info, remove default and test pages, and stop the web server if it is not needed.', out)
    return G('A web server is running (' + ', '.join(names) + ') and no common weakness was found.', out)

# ------------------------------------------------------------------ 10. Compromise Indicators
category('Compromise Indicators')

AV_DOMAIN_RX = re.compile(r'(ubuntu\.com|canonical\.com|debian\.org|redhat\.com|fedoraproject\.org|centos\.org|rockylinux\.org|almalinux\.org|kali\.org|clamav\.net|microsoft\.com|windowsupdate|sophos\.com|eset\.com|kaspersky|bitdefender|mcafee|symantec|norton|malwarebytes|avast|avg\.com|crowdstrike|sentinelone|trendmicro|fortinet\.com|snapcraft\.io)', re.I)

@check('Hosts file')
def _():
    lines = active_lines('/etc/hosts')
    std_names = {'localhost', 'localhost.localdomain', 'localhost4', 'localhost6', 'localhost4.localdomain4', 'localhost6.localdomain6', 'ip6-localhost', 'ip6-loopback', 'ip6-localnet',
                 'ip6-mcastprefix', 'ip6-allnodes', 'ip6-allrouters', 'ip6-allhosts', F.hostname.lower(), F.hostname.split('.')[0].lower()}
    av, odd = [], []
    for l in lines:
        p = l.split('#')[0].split()
        if len(p) < 2:
            continue
        names = [n.lower() for n in p[1:]]
        if any(AV_DOMAIN_RX.search(n) for n in names):
            av.append(l)
        elif not all(n in std_names for n in names) and not p[0].startswith('127.0.1.1'):
            odd.append(l)
    out = join_or(lines, '(hosts file is empty)')
    if av:
        return B('The hosts file has entries for update or antivirus websites. Malware uses this to block updates.', out, 'High', 'Remove these lines from /etc/hosts and run a full malware scan.', '\n'.join(av))
    if odd:
        return B('The hosts file has ' + str(len(odd)) + ' custom entr(y/ies) besides localhost (this is only a note: custom entries are common).', out, 'Low', 'Check each line. Remove entries that are not approved.', '\n'.join(odd))
    return G('The hosts file has only the standard entries.', out)

KNOWN_DNS = ('8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220')

@check('Proxy and DNS settings')
def _():
    proxy = []
    files = ['/etc/environment', '/etc/profile', '/etc/bash.bashrc', '/etc/bashrc', '/etc/dnf/dnf.conf', '/etc/yum.conf'] + glob_files('/etc/profile.d/*.sh') + glob_files('/etc/apt/apt.conf.d/*') + ['/etc/apt/apt.conf']
    for f in files:
        for l in active_lines(f):
            if re.match(r'(export\s+)?(http|https|ftp|all)_proxy\s*=\s*["\']?\S+', l, re.I) or re.match(r'Acquire::https?::Proxy\s+"\S+', l, re.I) or re.match(r'proxy\s*=\s*\S+', l):
                proxy.append(f + ': ' + short(re.sub(r'://[^@/\s]+@', '://***@', l), 120))
    dns = []
    for l in active_lines('/etc/resolv.conf'):
        m = re.match(r'nameserver\s+(\S+)', l)
        if m:
            dns.append(m.group(1))
    if which('resolvectl') and unit_running(r'systemd-resolved'):
        rc, o = run(['resolvectl', 'status'], 15)
        for m in re.finditer(r'DNS Servers?:\s*(.+)', o):
            dns += [x for x in m.group(1).split() if re.match(r'^[0-9a-f.:]+$', x)]
    dns = sorted(set(d for d in dns if not d.startswith('127.') and d != '::1'))
    unk = [d for d in dns if not is_private_ip(d) and d not in KNOWN_DNS and ':' not in d]
    out = 'Proxy settings:\n' + join_or(proxy, '(none)') + '\n\nDNS servers: ' + (', '.join(dns) if dns else '(only the local stub resolver)')
    bad, sev = [], 'Low'
    if proxy and not PROXY_ALLOWED:
        bad.append('A proxy is set. Confirm with the client that it is approved (malware and interception tools also use this).')
        if any(re.search(r'127\.0\.0\.1|localhost|\[::1\]', p) for p in proxy):
            sev = 'Medium'
    if unk:
        bad.append('Unknown public DNS server(s): ' + ', '.join(unk) + '. (ISP DNS may be normal; confirm with the client.)')
    if bad:
        return B(' '.join(bad), out, sev, 'Remove proxy settings that are not approved. Use only the DNS servers the client expects.', out)
    return G('No unapproved proxy and no unknown public DNS server.', out)

@check('Library preload hijack (ld.so.preload)')
def _():
    ev, bad, sevs = [], [], []
    pre = active_lines('/etc/ld.so.preload')
    if exists('/etc/ld.so.preload'):
        ev.append('/etc/ld.so.preload: ' + (', '.join(pre) if pre else '(empty)'))
        if pre:
            odd = [p for p in pre if re.match(r'^(/tmp|/var/tmp|/dev/shm|/home|/root|/run)/', p) or os.path.basename(p).startswith('.') or not exists(p)]
            bad.append('/etc/ld.so.preload loads a library into EVERY program: ' + ', '.join(pre)); sevs.append('Critical' if odd else 'High')
    for f in ['/etc/ld.so.conf'] + glob_files('/etc/ld.so.conf.d/*.conf'):
        for l in active_lines(f):
            if re.match(r'^(/tmp|/var/tmp|/dev/shm|/home|/run/user)\b', l):
                bad.append(f + ' adds a user-writable library folder (' + l + ')'); sevs.append('High')
                ev.append(f + ': ' + l)
    for f in ['/etc/environment', '/etc/profile'] + glob_files('/etc/profile.d/*.sh'):
        for l in active_lines(f):
            if re.search(r'\bLD_PRELOAD\s*=', l) or re.search(r'\bLD_LIBRARY_PATH\s*=\s*["\']?(/tmp|/dev/shm|/var/tmp|/home)', l):
                bad.append(f + ' sets ' + short(l, 80)); sevs.append('High')
                ev.append(f + ': ' + l)
    if bad:
        return B('; '.join(bad) + '. Rootkits use this to hide.', '\n'.join(ev), worst(sevs), 'Investigate immediately. Remove the entry only after you know what the library is, and run a rootkit scan.', '\n'.join(ev))
    return G('No library preload hijack was found.', '\n'.join(ev) or '(/etc/ld.so.preload does not exist; library folders and environment files are clean)')

LOG_RX_FAIL = re.compile(r'Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+)')
LOG_RX_INV = re.compile(r'Invalid user (\S*) from (\S+)')
LOG_RX_ACC = re.compile(r'Accepted (\S+) for (\S+) from (\S+)')

def _read_auth_logs():
    txt, src = '', ''
    for base in ('/var/log/auth.log', '/var/log/secure'):
        for f in [base, base + '.1'] + sorted(glob.glob(base + '-*'))[-2:]:
            if exists(f) and not f.endswith('.gz'):
                txt += read(f) + '\n'
                src += f + ' '
    if not txt.strip() and which('journalctl'):
        rc, o = run(['journalctl', '--no-pager', '-o', 'cat', '--since', '30 days ago', '-u', 'ssh', '-u', 'sshd', '-u', 'ssh.socket'], 60)
        if rc == 0:
            txt, src = o, 'journalctl (ssh, last 30 days)'
            rc, o = run(['journalctl', '--no-pager', '-o', 'cat', '--since', '30 days ago', '_COMM=sudo'], 60)
            if rc == 0:
                txt += '\n' + o
            if not txt.strip():
                src = 'journal-empty'
    return txt, src.strip()

@check('Login warning signs (SSH and sudo logs)')
def _():
    txt, src = _read_auth_logs()
    if src == 'journal-empty':
        return G('The system journal has no SSH or sudo login activity for the last 30 days.', '(journal read: no entries)')
    if not txt.strip():
        return N('No authentication log was found (no auth.log / secure file and no journal entries), so login attempts could not be read.')
    fails, accepted = {}, []
    total = 0
    for l in txt.splitlines():
        m = LOG_RX_FAIL.search(l)
        if m:
            total += 1
            fails[m.group(2)] = fails.get(m.group(2), 0) + 1
            continue
        m = LOG_RX_INV.search(l)
        if m:
            total += 1
            fails[m.group(2)] = fails.get(m.group(2), 0) + 1
            continue
        m = LOG_RX_ACC.search(l)
        if m:
            accepted.append((m.group(1), m.group(2), m.group(3)))
    sudo_fail = len(re.findall(r'sudo:.*(authentication failure|incorrect password attempts)|FAILED su', txt))
    top = sorted(fails.items(), key=lambda x: -x[1])[:5]
    brute_ok = sorted(set('%s from %s (%d failed attempts before)' % (u, ip, fails[ip]) for meth, u, ip in accepted if meth == 'password' and fails.get(ip, 0) >= 20))
    root_pw = [a for a in accepted if a[0] == 'password' and a[1] == 'root']
    out = ('Log source: ' + src + '\nFailed SSH logins: ' + str(total) + ' from ' + str(len(fails)) + ' address(es)\nSuccessful SSH logins: ' + str(len(accepted)) + '\nFailed sudo/su: ' + str(sudo_fail) +
           '\n\nTop sources of failed logins:\n' + join_or(['%s  %d' % (ip, c) for ip, c in top], '(none)'))
    bad, sevs = [], []
    if brute_ok:
        bad.append('A login succeeded after many failed attempts from the same address (possible successful password guessing): ' + '; '.join(brute_ok[:3])); sevs.append('High')
    if root_pw:
        bad.append('root logged in over SSH with a password ' + str(len(root_pw)) + ' time(s)'); sevs.append('High')
    if total >= 1000 or (top and top[0][1] >= 200):
        bad.append(str(total) + ' failed SSH logins were logged (' + (top[0][0] + ' alone made ' + str(top[0][1]) if top else '') + '). This server is being brute-forced'); sevs.append('Medium')
    if sudo_fail >= 10:
        bad.append(str(sudo_fail) + ' failed sudo/su attempts were logged'); sevs.append('Low')
    if bad:
        return B('; '.join(bad) + '.', out, worst(sevs), 'Check who did these logins and confirm they were approved. Use SSH keys only, block the attacking addresses (fail2ban), and keep the logs as evidence.', out)
    return G('No brute-force pattern, no root password login and no suspicious login success in the available logs.', out)

@check('Log and history tampering signs')
def _():
    bad, sevs, ev = [], [], []
    for name, home in user_homes():
        for h in ('.bash_history', '.zsh_history', '.history', '.sh_history', '.mysql_history'):
            p = home + '/' + h
            if os.path.islink(p) and os.readlink(p) == '/dev/null':
                bad.append(p + ' is linked to /dev/null (command history is thrown away)'); sevs.append('High')
                ev.append(p + ' -> /dev/null')
        for rc in ('.bashrc', '.profile', '.bash_profile', '.zshrc'):
            for l in active_lines(home + '/' + rc):
                if re.match(r'(export\s+)?(unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|HISTFILESIZE=0)|set\s+\+o\s+history', l):
                    bad.append(home + '/' + rc + ' turns shell history off (' + l + ')'); sevs.append('Medium')
                    ev.append(home + '/' + rc + ': ' + l)
    for f in ['/etc/profile', '/etc/bash.bashrc', '/etc/bashrc'] + glob_files('/etc/profile.d/*.sh'):
        for l in active_lines(f):
            if re.match(r'(export\s+)?(unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|HISTFILESIZE=0)', l):
                bad.append(f + ' turns shell history off for everyone (' + l + ')'); sevs.append('Medium')
                ev.append(f + ': ' + l)
    if not F.container and F.uptime_days > 1:
        for p in ('/var/log/wtmp', '/var/log/lastlog'):
            try:
                if exists(p) and os.stat(p).st_size == 0:
                    bad.append(p + ' is empty (login records were wiped, or the file was truncated)'); sevs.append('Medium')
                    ev.append(p + ': 0 bytes')
            except Exception:
                pass
        for p in ('/var/log/auth.log', '/var/log/secure', '/var/log/syslog', '/var/log/messages'):
            try:
                if exists(p) and os.stat(p).st_size == 0 and unit_running(r'rsyslog'):
                    bad.append(p + ' is empty while rsyslog is running (log was wiped?)'); sevs.append('Medium')
                    ev.append(p + ': 0 bytes')
            except Exception:
                pass
    if bad:
        return B('; '.join(bad) + '. Attackers do this to hide their work.', '\n'.join(ev), worst(sevs), 'Find out who changed this and why. Restore normal history/logging and keep a copy of the logs for investigation.', '\n'.join(ev))
    return G('No sign of history or log tampering was found.', '(history links, shell startup files and log file sizes checked)')

@check('Traffic interception certificates')
def _():
    rx = re.compile(r'Fiddler|Burp|PortSwigger|mitmproxy|Charles Proxy|DO_NOT_TRUST|Proxyman|Wireshark|OWASP|Zed Attack|\bZAP\b', re.I)
    dirs = ['/usr/local/share/ca-certificates', '/etc/pki/ca-trust/source/anchors', '/etc/pki/trust/anchors', '/etc/ca-certificates/trust-source/anchors']
    files = []
    for d in dirs:
        for f in glob_files(d + '/*'):
            if f.endswith(('.crt', '.pem', '.cer')):
                files.append(f)
    rows, hit = [], []
    for f in files:
        subj = ''
        if which('openssl'):
            rc, o = run(['openssl', 'x509', '-noout', '-subject', '-issuer', '-in', f], 10)
            if rc == 0:
                subj = ' | '.join(o.strip().splitlines())
        rows.append(f + '   ' + short(subj, 160))
        if rx.search(subj) or rx.search(os.path.basename(f)):
            hit.append(f + '   ' + short(subj, 160))
    out = 'Custom root certificates added by an admin: ' + str(len(files)) + '\n' + join_or(rows, '(none)')
    if hit:
        return B('A root certificate from a traffic interception tool (Burp, mitmproxy, ZAP, Fiddler, etc.) is trusted on this system. It can be used to read HTTPS traffic.', out, 'High', 'Remove these certificates (and run update-ca-certificates --fresh) if they are not needed for approved testing.', '\n'.join(hit))
    return G('No known interception-tool root certificate found. (Unknown company inspection certificates cannot be judged by a script.)', out)

MINER_RX = re.compile(r'^(xmrig|minerd|cpuminer|cgminer|bfgminer|ethminer|nbminer|kdevtmpfsi|kinsing|kthreaddi|xmr-stak|lolminer|t-rex)$', re.I)
HACK_PROC_RX = re.compile(r'^(msfconsole|msfvenom|meterpreter|hydra|john|hashcat|sqlmap|nikto|responder|mitmproxy|mitmdump|bettercap|ettercap|aircrack-ng|airodump-ng|aireplay-ng|reaver|wifite|chisel|ligolo.*|crackmapexec|netexec|evil-winrm|ncrack|medusa|lazagne|mimipenguin|pspy.*|linpeas.*|linenum.*)$', re.I)

@check('Suspicious running programs')
def _():
    me = os.getpid()
    crit, high, med = [], [], []
    for p in get_procs():
        if p['pid'] in (me, os.getppid()):
            continue
        exe, comm, cmd = p['exe'], p['comm'], p['cmd']
        label = '%s (pid %d)  exe=%s' % (comm, p['pid'], exe or '-')
        if MINER_RX.match(comm) or MINER_RX.match(os.path.basename(exe.replace(' (deleted)', ''))):
            crit.append(label + '  [crypto miner name]')
            continue
        if suspicious_text(cmd) and not re.match(r'^(grep|egrep|vim|vi|nano|less|man|apt|dpkg|python3?|sudo)', comm):
            crit.append(label + '  cmd: ' + short(cmd, 110) + '  [reverse-shell / download pattern]')
            continue
        if HACK_PROC_RX.match(comm):
            high.append(label + '  [hacking tool name]')
            continue
        e = exe.replace(' (deleted)', '')
        if ' (deleted)' in exe and re.match(r'^(/tmp|/var/tmp|/dev/shm|/home|/root|/run/user)', e):
            high.append(label + '  [program was deleted from disk while running: typical for malware]')
            continue
        if exe.startswith('/memfd:') and not re.search(r'runc|crun|dmz|containerd|docker|podman|conmon|systemd', exe + ' ' + comm, re.I):
            med.append(label + '  [runs from memory only (memfd); some container tools do this on purpose]')
            continue
        if cmd.startswith('[') and exe and not p['comm'].startswith('['):
            high.append(label + '  [pretends to be a kernel thread: ' + short(cmd, 40) + ']')
            continue
        if TEMP_PATH_RX.match(e) and not e.startswith('/tmp/.mount_') and not re.match(r'^/(tmp|var/tmp)/(\.org\.chromium|snap-private-tmp)', e):
            med.append(label + '  [runs from a Temp folder]')
    flagged = crit + high + med
    out = 'Running processes checked: ' + str(len(get_procs())) + '\n\nFlagged:\n' + join_or(flagged, '(none)')
    if crit:
        return B('Crypto miner or reverse-shell activity is running: ' + '; '.join(short(x.split('  ')[0], 50) for x in crit[:4]) + '.', out, 'Critical', 'Investigate immediately. Isolate the machine, check who started these programs, and keep evidence.', '\n'.join(flagged))
    if high:
        return B('Hacking-tool names, deleted/memory-only programs or fake kernel threads are running: ' + '; '.join(short(x.split('  ')[0], 50) for x in high[:4]) + '.', out, 'High', 'Investigate immediately. Check who started these programs.', '\n'.join(flagged))
    if med:
        return B('Program(s) are running from a Temp folder or from memory only: ' + '; '.join(short(x.split('  ')[0], 50) for x in med[:4]) + '.', out, 'Medium', 'Check these programs. Malware often runs from these folders.', '\n'.join(flagged))
    return G('No miner, reverse-shell, hacking-tool or Temp-folder program is running.', out)

BACKDOOR_PORTS = {4444: 'Metasploit default', 31337: 'classic backdoor', 1337: 'common backdoor', 12345: 'NetBus', 54321: 'backdoor', 6666: 'backdoor/IRC bot', 6667: 'IRC'}
MINER_PORTS = {3333: 'miner pool', 14444: 'miner pool', 14433: 'miner pool', 45560: 'miner pool', 45700: 'miner pool'}

@check('Suspicious network connections')
def _():
    flagged, ev = [], []
    for s in sockets():
        if s['proto'].startswith('tcp') and s['state'] == '01' and not is_private_ip(s['raddr']) and not s['raddr'].startswith(('0.', '::')):
            why = BACKDOOR_PORTS.get(s['rport']) or MINER_PORTS.get(s['rport'])
            if why:
                flagged.append('Outgoing connection to %s:%d (%s) by %s (pid %s)' % (s['raddr'], s['rport'], why, s['proc'] or '?', s['pid'] or '?'))
    for l in listeners():
        if l['external'] and l['port'] in BACKDOOR_PORTS and l['proto'] == 'tcp':
            flagged.append('Listening on %s:%d (%s) by %s (pid %s)' % (l['addr'], l['port'], BACKDOOR_PORTS[l['port']], l['proc'] or '?', l['pid'] or '?'))
    est = [s for s in sockets() if s['proto'].startswith('tcp') and s['state'] == '01']
    out = 'Established TCP connections: ' + str(len(est)) + '\n\nFlagged:\n' + join_or(flagged, '(none)')
    if flagged:
        return B(str(len(flagged)) + ' network connection(s) or listener(s) use ports often seen with backdoors or crypto miners.', out, 'Medium', 'Check the process behind each one. Block the remote address if it is not approved.', '\n'.join(flagged))
    return G('No connection or listener on a typical backdoor or miner port.', out)

# ------------------------------------------------------------------ 11. Extra Hardening
category('Extra Hardening')

RISKY_PERMS = {'cookies', 'proxy', 'nativemessaging', 'webrequest', 'webrequestblocking', 'debugger', 'management'}
ALL_SITES = ('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*')

def _msg_name(extdir, name):
    m = re.match(r'__MSG_(.+)__$', name)
    if not m:
        return name
    for loc in glob.glob(extdir + '/_locales/en*/messages.json'):
        try:
            d = json.loads(read(loc))
            for k, v in d.items():
                if k.lower() == m.group(1).lower():
                    return v.get('message', name)
        except Exception:
            pass
    return name

@check('Browser extensions (Chrome, Chromium, Edge, Brave, Firefox)')
def _():
    rows, risky = [], []
    chrome_dirs = ['.config/google-chrome', '.config/chromium', '.config/BraveSoftware/Brave-Browser', '.config/microsoft-edge', '.config/vivaldi', 'snap/chromium/common/chromium']
    for user, home in user_homes():
        for cd in chrome_dirs:
            base = home + '/' + cd
            for mf in glob.glob(base + '/*/Extensions/*/*/manifest.json'):
                try:
                    d = json.loads(read(mf))
                except Exception:
                    continue
                extdir = os.path.dirname(mf)
                nm = _msg_name(extdir, str(d.get('name', '?')))
                perms = set(str(x).lower() for x in d.get('permissions', []) if isinstance(x, str))
                hosts = set(str(x) for x in (d.get('host_permissions', []) or []) + [x for x in d.get('permissions', []) if isinstance(x, str)])
                allsites = any(h in ALL_SITES for h in hosts)
                dang = sorted(perms & RISKY_PERMS)
                isr = allsites and bool(dang)
                rows.append([user, cd.split('/')[-1] if 'snap' not in cd else 'chromium(snap)', short(nm, 40), d.get('version', ''), 'RISKY' if isr else ''])
                if isr:
                    risky.append(user + ': ' + nm + ' (' + cd.split('/')[-1] + ') reads all websites + ' + ', '.join(dang))
        for ff in glob.glob(home + '/.mozilla/firefox/*/extensions.json') + glob.glob(home + '/snap/firefox/common/.mozilla/firefox/*/extensions.json'):
            try:
                d = json.loads(read(ff))
            except Exception:
                continue
            for a in d.get('addons', []):
                if a.get('type') != 'extension' or not a.get('active') or a.get('location') not in ('app-profile',):
                    continue
                nm = (a.get('defaultLocale') or {}).get('name', a.get('id', '?'))
                up = a.get('userPermissions') or a.get('optionalPermissions') or {}
                perms = set(str(x).lower() for x in up.get('permissions', []))
                origins = set(up.get('origins', []))
                isr = bool(origins & set(ALL_SITES)) and bool(perms & RISKY_PERMS)
                rows.append([user, 'firefox', short(nm, 40), a.get('version', ''), 'RISKY' if isr else ''])
                if isr:
                    risky.append(user + ': ' + nm + ' (firefox) reads all websites + ' + ', '.join(sorted(perms & RISKY_PERMS)))
    if not rows:
        return G('No browser extensions were found (or no supported browser profile exists).')
    out = fmt_table(rows, ['User', 'Browser', 'Extension', 'Version', 'Flag'])
    if risky:
        return B('Extension(s) can read all websites and also use powerful permissions (cookies, proxy, native apps): ' + '; '.join(risky[:5]) + '.', out, 'Low', 'Remove extensions that are not approved. Allow only needed extensions.', '\n'.join(risky))
    return G(str(len(rows)) + ' extension(s) found; none combines all-website access with powerful permissions.', out)

CRED_FILES = [
    ('.netrc', r'^\s*(password|login)\b|machine\s+\S+.*\bpassword\b', 'netrc password', 'Medium'),
    ('.git-credentials', r'https?://[^/\s:]+:[^@\s]+@', 'git password/token in clear text', 'Medium'),
    ('.aws/credentials', r'aws_secret_access_key\s*=', 'AWS secret access key', 'High'),
    ('.pgpass', r'^[^#\n][^:]*:[^:]*:[^:]*:[^:]*:.+', 'PostgreSQL password', 'Medium'),
    ('.my.cnf', r'^\s*password\s*=\s*\S+', 'MySQL password', 'Medium'),
    ('.docker/config.json', r'"auth"\s*:\s*"[^"]+"', 'Docker registry login', 'Medium'),
    ('.smbcredentials', r'password\s*=', 'Samba credentials', 'Medium'),
    ('.config/rclone/rclone.conf', r'\b(pass|secret_access_key|client_secret|token)\s*=\s*\S+', 'rclone stored secrets', 'Medium'),
    ('.azure/accessTokens.json', r'accessToken', 'Azure access token', 'High'),
    ('.config/gcloud/application_default_credentials.json', r'client_secret|private_key|refresh_token', 'Google Cloud credentials', 'High'),
    ('.kube/config', r'(client-key-data|token):\s*\S+', 'Kubernetes credentials', 'High'),
    ('.npmrc', r'_authToken\s*=|_password\s*=', 'npm token', 'Medium'),
    ('.config/filezilla/sitemanager.xml', r'<Pass[^>]*>.+</Pass>', 'FileZilla saved password', 'Medium'),
]

@check('Saved credentials (cloud keys, netrc, Remmina, fstab)')
def _():
    found, sevs = [], []
    for user, home in user_homes():
        for rel, rx, kind, sv in CRED_FILES:
            p = home + '/' + rel
            if exists(p) and re.search(rx, read(p)[:200000], re.M):
                found.append('%s  (%s)' % (p, kind)); sevs.append(sv)
        for p in glob.glob(home + '/.local/share/remmina/*.remmina') + glob.glob(home + '/.remmina/*.remmina') + glob.glob(home + '/.config/remmina/*.remmina'):
            if re.search(r'^password\s*=\s*\S+', read(p), re.M):
                found.append('%s  (saved remote-desktop password)' % p); sevs.append('Medium')
    for l in active_lines('/etc/fstab'):
        if re.search(r'\b(cifs|smbfs)\b', l) and re.search(r'(^|[,\s])password=', l):
            found.append('/etc/fstab  (network share password in clear text, readable by every user)'); sevs.append('Medium')
    out = join_or(found, '(none found)') + '\n\n(File names only. The secrets themselves were NOT read out or saved.)'
    if found:
        return B(str(len(found)) + ' file(s) store passwords or keys in clear text. Anyone who can read these files can use them.', out, worst(sevs), 'Move secrets to a password manager or a secrets store, protect the files with chmod 600, and rotate any key that was exposed.', '\n'.join(found))
    return G('No clear-text saved credential file was found in the user folders.', out)

def _ssh_key_info(path):
    try:
        raw = open(path, 'rb').read(16384).decode('latin-1')
    except Exception:
        return None
    m = re.search(r'-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----(.*?)(-----END|$)', raw, re.S)
    if not m:
        return None
    kind, body = m.group(1).strip(), m.group(2)
    if kind == 'OPENSSH':
        try:
            b = base64.b64decode(''.join(body.split()) + '==')
            if b.startswith(b'openssh-key-v1\x00'):
                n = struct.unpack('>I', b[15:19])[0]
                cipher = b[19:19 + n].decode('latin-1')
                return ('OpenSSH', cipher != 'none')
        except Exception:
            return ('OpenSSH', None)
    if kind == 'ENCRYPTED':
        return ('PKCS8', True)
    return (kind or 'PKCS8', 'ENCRYPTED' in body[:300])

@check('SSH private keys without passphrase')
def _():
    rows, bad = [], []
    for user, home in user_homes():
        d = home + '/.ssh'
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            p = d + '/' + f
            if f.endswith('.pub') or f in ('known_hosts', 'authorized_keys', 'config', 'authorized_keys2') or not os.path.isfile(p):
                continue
            info = _ssh_key_info(p)
            if info:
                enc = info[1]
                rows.append([user, p, info[0], 'passphrase' if enc else 'NO passphrase' if enc is False else 'unknown'])
                if enc is False:
                    bad.append(p)
    out = fmt_table(rows, ['User', 'Key file', 'Type', 'Protection']) if rows else '(no SSH private keys found)'
    if bad:
        sv = 'Medium' if F.has_gui else 'Low'
        return B(str(len(bad)) + ' SSH private key(s) have no passphrase. Anyone who copies the file can log in to the servers it opens. (Keys used by automation may be intended.)', out, sv,
                 'Protect personal keys with a passphrase (ssh-keygen -p), keep key files at chmod 600, and use restricted keys for automation.', '\n'.join(bad))
    return G('No unprotected SSH private key was found.', out)

@check('Saved Wi-Fi networks')
def _():
    open_nets, wep, rows = [], [], []
    import configparser
    for f in glob_files('/etc/NetworkManager/system-connections/*'):
        cp = configparser.ConfigParser(strict=False, interpolation=None)
        try:
            cp.read_string(read(f))
        except Exception:
            continue
        t = cp.get('connection', 'type', fallback='')
        if t not in ('wifi', '802-11-wireless'):
            continue
        name = cp.get('connection', 'id', fallback=os.path.basename(f))
        auto = cp.get('connection', 'autoconnect', fallback='true').lower() != 'false'
        sec = cp.get('wifi-security', 'key-mgmt', fallback=cp.get('802-11-wireless-security', 'key-mgmt', fallback=''))
        mode = cp.get('wifi', 'mode', fallback='infrastructure')
        if mode == 'ap':
            continue
        if cp.has_option('wifi-security', 'wep-key0') or sec == 'none' and cp.has_section('wifi-security'):
            kind = 'WEP'
            wep.append(name)
        elif not sec:
            kind = 'Open'
            if auto:
                open_nets.append(name)
        else:
            kind = sec
        rows.append([name, kind, ('auto-connect' if auto else 'manual') + '  [' + os.path.basename(f) + ']'])
    for f in ['/etc/wpa_supplicant/wpa_supplicant.conf'] + glob_files('/etc/wpa_supplicant/*.conf'):
        for blk in re.findall(r'network\s*=\s*\{(.*?)\}', read(f), re.S):
            m = re.search(r'ssid\s*=\s*"([^"]*)"', blk)
            nm = m.group(1) if m else '?'
            if re.search(r'key_mgmt\s*=\s*NONE', blk) and not re.search(r'wep_key', blk):
                open_nets.append(nm); rows.append([nm, 'Open', 'wpa_supplicant'])
    for f in glob_files('/var/lib/iwd/*.open'):
        nm = os.path.basename(f)[:-5]
        open_nets.append(nm); rows.append([nm, 'Open', 'iwd'])
    out = fmt_table(rows, ['Profile', 'Security', 'Connect']) if rows else '(no saved Wi-Fi profiles)'
    if wep:
        return B('Saved Wi-Fi profile(s) use old WEP security: ' + ', '.join(wep) + '. WEP can be broken in minutes.', out, 'Medium', 'Remove WEP profiles. Use WPA2/WPA3 networks only.', out)
    if open_nets:
        return B('Saved open (no password) Wi-Fi network(s): ' + ', '.join(sorted(set(open_nets))) + '. The system may join them automatically.', out, 'Low', 'Remove open Wi-Fi profiles. Use only protected networks.', '\n'.join(n + '   (security: Open, no password)' for n in sorted(set(open_nets))))
    return G('No saved open or WEP Wi-Fi profile.', out)

@check('Mandatory access control (SELinux / AppArmor)')
def _():
    ev = []
    se_mode = None
    if exists('/sys/fs/selinux/enforce'):
        se_mode = 'enforcing' if read('/sys/fs/selinux/enforce').strip() == '1' else 'permissive'
    cfg = re.search(r'^SELINUX\s*=\s*(\w+)', read('/etc/selinux/config'), re.M)
    aa_on = read('/sys/module/apparmor/parameters/enabled').strip().upper() == 'Y'
    profiles = [l for l in lines_of('/sys/kernel/security/apparmor/profiles')] if aa_on else []
    enforce = len([l for l in profiles if '(enforce)' in l])
    ev.append('SELinux: ' + (se_mode or ('disabled/not present' + (' (config: ' + cfg.group(1) + ')' if cfg else ''))))
    ev.append('AppArmor: ' + ('on, ' + str(len(profiles)) + ' profiles (' + str(enforce) + ' enforcing)' if aa_on else 'off/not present'))
    if F.container:
        return G('This is a container; mandatory access control belongs to the host.', '\n'.join(ev))
    if se_mode == 'enforcing' or (aa_on and enforce > 0):
        return G('Mandatory access control is active (' + ('SELinux enforcing' if se_mode == 'enforcing' else 'AppArmor with enforcing profiles') + ').', '\n'.join(ev))
    if F.is_rhel or se_mode or cfg:
        if se_mode == 'permissive':
            return B('SELinux is in permissive mode: it logs problems but blocks nothing.', '\n'.join(ev), 'Medium', 'Set SELINUX=enforcing in /etc/selinux/config and fix the denials shown in the audit log.', '\n'.join(ev))
        return B('SELinux is disabled, so there is no mandatory access control to limit a hacked service.', '\n'.join(ev), 'Medium', 'Set SELINUX=enforcing in /etc/selinux/config, relabel and reboot (test first).', '\n'.join(ev))
    if F.is_deb or F.is_suse:
        return B('AppArmor is not active (no enforcing profiles), so there is no mandatory access control to limit a hacked service.', '\n'.join(ev), 'Low', 'Install and enable apparmor and apparmor-profiles, then reboot.', '\n'.join(ev))
    return N('Mandatory access control could not be judged for this distribution.', '\n'.join(ev))

def sysctl(name):
    return read('/proc/sys/' + name.replace('.', '/')).strip()

@check('Kernel memory protections (ASLR, ptrace, symlinks)')
def _():
    if F.container:
        return G('This is a container; kernel settings belong to the host.')
    keys = ['kernel.randomize_va_space', 'vm.mmap_min_addr', 'fs.protected_hardlinks', 'fs.protected_symlinks', 'kernel.kptr_restrict', 'kernel.dmesg_restrict', 'kernel.yama.ptrace_scope', 'kernel.unprivileged_bpf_disabled']
    vals = {k: sysctl(k) for k in keys}
    out = '\n'.join('%s = %s' % (k, v if v != '' else '(not present)') for k, v in vals.items())
    bad, sev = [], 'Low'
    if vals['kernel.randomize_va_space'] in ('0', '1'):
        bad.append('ASLR is not fully on (randomize_va_space = ' + vals['kernel.randomize_va_space'] + ', should be 2)'); sev = 'Medium'
    try:
        if vals['vm.mmap_min_addr'] and int(vals['vm.mmap_min_addr']) < 4096:
            bad.append('mmap_min_addr is ' + vals['vm.mmap_min_addr'] + ' (NULL-pointer attacks are easier)'); sev = 'Medium'
    except ValueError:
        pass
    for k in ('fs.protected_hardlinks', 'fs.protected_symlinks'):
        if vals[k] == '0':
            bad.append(k + ' = 0 (link attacks in shared folders are possible)'); sev = 'Medium'
    weak = []
    if vals['kernel.kptr_restrict'] == '0':
        weak.append('kptr_restrict=0')
    if vals['kernel.dmesg_restrict'] == '0':
        weak.append('dmesg_restrict=0')
    if vals['kernel.yama.ptrace_scope'] == '0':
        weak.append('ptrace_scope=0')
    if vals['kernel.unprivileged_bpf_disabled'] == '0':
        weak.append('unprivileged_bpf_disabled=0')
    if len(weak) >= 3:
        bad.append('Several kernel information/debug protections are off (' + ', '.join(weak) + ')')
    if bad:
        return B('; '.join(bad) + '.', out, sev, 'Set the recommended values in /etc/sysctl.d/ (randomize_va_space=2, protected_hardlinks=1, protected_symlinks=1, kptr_restrict=1, dmesg_restrict=1, ptrace_scope=1).', out)
    return G('ASLR and the kernel memory/link protections are on.', out)

@check('Network kernel settings (source routing, SYN cookies, forwarding)')
def _():
    if F.container:
        return G('This is a container; kernel network settings belong to the host.')
    keys = ['net.ipv4.ip_forward', 'net.ipv4.conf.all.accept_source_route', 'net.ipv4.tcp_syncookies', 'net.ipv4.conf.all.rp_filter', 'net.ipv4.icmp_echo_ignore_broadcasts']
    vals = {k: sysctl(k) for k in keys}
    out = '\n'.join('%s = %s' % (k, v if v != '' else '(not present)') for k, v in vals.items())
    # effective rp_filter = the larger of "all" and the interface value
    base = '/proc/sys/net/ipv4/conf/'
    eff = {}
    try:
        allv = int(read(base + 'all/rp_filter').strip() or 0)
        for ifn in sorted(os.listdir(base)):
            if ifn in ('all', 'default', 'lo'):
                continue
            iv = int(read(base + ifn + '/rp_filter').strip() or 0)
            eff[ifn] = max(allv, iv)
    except Exception:
        eff = {}
    if eff:
        out += '\nEffective rp_filter per interface: ' + ', '.join('%s=%d' % (k, v) for k, v in eff.items())
    rp_off = [k for k, v in eff.items() if v == 0] if eff else ([] if vals['net.ipv4.conf.all.rp_filter'] != '0' else ['all'])
    router = bool(pkg_match(r'^(docker|docker-ce|docker\.io|libvirt-daemon|lxc|lxd|podman|kubelet|k3s|wireguard|openvpn|strongswan|frr|bird|quagga|libvirt-daemon-system)')) or bool(unit_running(r'docker|libvirt|openvpn|wg-quick|strongswan|frr|k3s|kubelet'))
    bad, sevs = [], []
    if vals['net.ipv4.conf.all.accept_source_route'] == '1':
        bad.append('Source-routed packets are accepted (accept_source_route = 1)'); sevs.append('Medium')
    if vals['net.ipv4.tcp_syncookies'] == '0':
        bad.append('SYN cookies are off, so the system is easier to flood (tcp_syncookies = 0)'); sevs.append('Medium')
    if rp_off:
        bad.append('Reverse-path filtering is off on ' + ', '.join(rp_off) + ' (rp_filter = 0), so spoofed source addresses are not dropped'); sevs.append('Low')
    if vals['net.ipv4.icmp_echo_ignore_broadcasts'] == '0':
        bad.append('The system answers broadcast pings (smurf attack helper)'); sevs.append('Low')
    if vals['net.ipv4.ip_forward'] == '1' and not router:
        bad.append('IP forwarding is on although no router, VPN, Docker or VM service was found (ip_forward = 1)'); sevs.append('Low')
    if bad:
        return B('; '.join(bad) + '.', out, worst(sevs), 'Set these values in /etc/sysctl.d/: accept_source_route=0, tcp_syncookies=1, rp_filter=1, icmp_echo_ignore_broadcasts=1, ip_forward=0 (unless this is a router).', out)
    return G('Network kernel settings are safe' + (' (IP forwarding is on because a router/VPN/container service is installed).' if vals['net.ipv4.ip_forward'] == '1' else '.'), out)

SUID_OK = set('''passwd chsh chfn gpasswd newgrp su sudo sudoedit mount umount fusermount fusermount3 ping ping6 pkexec polkit-agent-helper-1 ssh-keysign dbus-daemon-launch-helper
unix_chkpwd chage expiry wall write crontab at locate mlocate plocate ssh-agent Xorg.wrap Xorg bsd-write pppd traceroute6.iputils mtr-packet snap-confine sg unix_update pam_timestamp_check
userhelper usernetctl staprun ksu screen dotlockfile mail-lock mail-unlock mail-touchlock lockfile procmail vmware-user-suid-wrapper chrome-sandbox bwrap Xwrapper ntfs-3g mount.nfs mount.cifs
cockpit-session lppasswd newuidmap newgidmap pkexec.real gpg-agent-wrapper su.real sudo.real doas fusermount-glusterfs rsh-redone-rsh ssh-keysign.real VBoxHeadless VBoxNetAdpCtl VBoxNetDHCP
VBoxNetNAT VBoxSDL VBoxVolInfo VBoxManage VirtualBoxVM Xvfb-run abrt-action-install-debuginfo-to-abrt-cache chrome_sandbox firejail unshare nvidia-modprobe pam_extrausers_chkpwd
ubuntu-core-launcher exim4 mailq.postfix postdrop postqueue newaliases.postfix sendmail.postfix mailq newaliases opiepasswd ccreds_chkpwd grub2-set-bootflag tcptraceroute traceroute'''.split())
SUID_GTFO = set('''bash sh dash zsh csh tcsh ksh find vim vi nano less more awk gawk mawk sed env nice nmap python python2 python3 perl ruby php node lua tclsh cp mv tar zip unzip gdb strace
tcpdump tee dd chmod chown docker base64 xxd od head tail cat man ed ex expect rsync wget curl socat nc ncat netcat openssl make gcc systemctl taskset time timeout watch xargs busybox
ionice flock ash sort cut tclsh8.6 julia jjs jrunscript rview rvim view vimdiff'''.split())

@check('SUID/SGID programs and file capabilities')
def _():
    fs = scan_fs()
    bad, sevs, ev = [], [], []
    unknown = []
    for p, mode, uid in fs.suid:
        base = re.sub(r'[0-9.]+$', '', os.path.basename(p)) or os.path.basename(p)
        name = os.path.basename(p)
        in_user = re.match(r'^(/home|/tmp|/var/tmp|/dev/shm|/srv|/mnt|/media|/root)/', p) is not None
        bit = 'SUID' if mode & 0o4000 else 'SGID'
        if name in SUID_GTFO or base in SUID_GTFO:
            bad.append('%s program %s can be used to become root' % (bit, p)); sevs.append('High')
        elif in_user and (mode & 0o4000):
            bad.append('SUID program in a user or Temp folder: ' + p); sevs.append('High')
        elif name not in SUID_OK and base not in SUID_OK:
            unknown.append('%s  %s  (owner uid %d)' % (oct(stat.S_IMODE(mode)), p, uid))
    caps = []
    if which('getcap'):
        rc, o = run(['getcap', '-r', '/usr', '/opt', '/srv', '/home', '/root', '/tmp'], 60)
        for l in o.splitlines():
            if re.search(r'cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module)', l):
                nm = os.path.basename(l.split()[0])
                if re.sub(r'[0-9.]+$', '', nm) in SUID_GTFO or nm in SUID_GTFO:
                    bad.append('Powerful capability on an interpreter/tool: ' + short(l, 100)); sevs.append('High')
                caps.append(short(l, 110))
    ev = ['SUID/SGID files found: ' + str(len(fs.suid)) + ('   (scan stopped early at the time limit)' if fs.truncated else ''),
          '\nUnusual SUID/SGID files (not in the standard list, for review):\n' + join_or(unknown, '(none)', 40),
          '\nFiles with powerful capabilities:\n' + join_or(caps, '(none / getcap not installed)', 20)]
    if bad:
        return B('; '.join(short(x, 110) for x in bad[:4]) + ('; and ' + str(len(bad) - 4) + ' more' if len(bad) > 4 else '') + '.', '\n'.join(ev), worst(sevs),
                 'Remove the SUID/SGID bit (chmod u-s,g-s <file>) or the capability from these files unless they are needed, and find out who set it.', '\n'.join(bad))
    return G('No interpreter, shell or user-folder program has the SUID/SGID bit or a dangerous capability.', '\n'.join(ev))

@check('World-writable files and PATH folders')
def _():
    fs = scan_fs()
    bad, sevs = [], []
    for p in fs.ww_files:
        bad.append('File that any user can change: ' + p); sevs.append('High' if re.match(r'^/(etc|usr/(s?bin|lib|local/s?bin)|boot)/', p) else 'Medium')
    for p in fs.ww_dirs:
        bad.append('Folder that any user can write to (no sticky bit): ' + p); sevs.append('High' if re.match(r'^/(etc|usr/(s?bin|local/s?bin))\b', p) else 'Medium')
    paths = set(['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin'])
    for f in ['/etc/environment', '/etc/login.defs'] + glob_files('/etc/sudoers.d/*') + ['/etc/sudoers']:
        for l in active_lines(f):
            m = re.search(r'(?:^|\s)(?:PATH|ENV_PATH|ENV_SUPATH|secure_path)\s*=\s*"?([^"\s]+)"?', l)
            if m:
                for d in m.group(1).split(':'):
                    if d in ('', '.'):
                        bad.append('PATH contains an empty or "." entry in ' + f + ' (programs in the current folder run first)'); sevs.append('Medium')
                    else:
                        paths.add(d)
    for d in sorted(paths):
        try:
            s = os.stat(d)
        except Exception:
            continue
        if (s.st_mode & 0o002) and not (s.st_mode & 0o1000):
            bad.append('PATH folder that any user can write to: ' + d); sevs.append('High')
        elif (s.st_mode & 0o020) and s.st_gid != 0 and s.st_uid == 0:
            try:
                gname = grp.getgrgid(s.st_gid).gr_name
            except Exception:
                gname = str(s.st_gid)
            if gname not in ('staff', 'root', 'wheel'):
                bad.append('PATH folder writable by group ' + gname + ': ' + d); sevs.append('Medium')
    out = ('Checked /etc, /usr, /opt, /boot and the PATH folders.' + ('  (scan stopped early at the time limit)' if fs.truncated else '') + '\n' + join_or(bad, '(none)', 30))
    if bad:
        return B(str(len(bad)) + ' system file(s)/folder(s) can be changed by ordinary users: ' + '; '.join(short(x.split(': ')[-1], 50) for x in bad[:3]) + ('...' if len(bad) > 3 else '') + '.', out, worst(sevs),
                 'Remove write access for normal users (chmod o-w) on these paths and find out why they were changed.', '\n'.join(bad[:20]))
    return G('No system file or PATH folder can be changed by ordinary users.', out)

HACK_TOOLS_HIGH = ['msfconsole', 'msfvenom', 'hydra', 'john', 'hashcat', 'responder', 'bettercap', 'crackmapexec', 'netexec', 'evil-winrm', 'lazagne', 'mimipenguin', 'ncrack', 'medusa', 'setoolkit', 'beef-xss', 'aircrack-ng', 'wifite', 'reaver']
HACK_TOOLS_MED = ['sqlmap', 'nikto', 'ettercap', 'mitmproxy', 'burpsuite', 'zaproxy', 'masscan', 'gobuster', 'ffuf', 'wpscan', 'dirb', 'dirbuster', 'theharvester', 'enum4linux', 'smbmap', 'chisel', 'ligolo-ng']
MINER_BINS = ['xmrig', 'minerd', 'cpuminer', 'cgminer', 'bfgminer', 'ethminer', 'nbminer', 'xmr-stak', 'lolminer', 't-rex']

@check('Hacking tools and crypto miners')
def _():
    if F.os_id in ('kali', 'parrot', 'blackarch'):
        return G('This is a penetration-testing distribution (' + F.os_name + '), so hacking tools are expected here.')
    found_h, found_m, found_x = [], [], []
    for t in HACK_TOOLS_HIGH:
        if which(t) and not approved(t, APPROVED_SOFTWARE):
            found_h.append(t + '  (' + which(t) + ')')
    for t in HACK_TOOLS_MED:
        if which(t) and not approved(t, APPROVED_SOFTWARE):
            found_m.append(t + '  (' + which(t) + ')')
    for t in MINER_BINS:
        if which(t):
            found_x.append(t + '  (' + which(t) + ')')
    for n in pkg_match(r'^(metasploit|hydra$|john$|hashcat$|sqlmap|nikto|aircrack|ettercap|bettercap|responder|burpsuite|zaproxy|xmrig)'):
        if not approved(n, APPROVED_SOFTWARE) and not any(n in x for x in found_h + found_m + found_x):
            found_m.append('package: ' + n)
    allf = found_x + found_h + found_m
    out = join_or(allf, '(none found)')
    if found_x:
        return B('Crypto-miner program(s) are installed: ' + ', '.join(x.split()[0] for x in found_x) + '.', out, 'Critical', 'Remove the miner, find how it got there, and scan the system for malware.', out)
    if found_h:
        return B('Hacking / password-cracking tool(s) are installed: ' + ', '.join(x.split()[0] for x in found_h) + '.', out, 'High', 'Remove these tools if they are not approved for security testing on this system.', out)
    if found_m:
        return B('Security-testing tool(s) are installed: ' + ', '.join(x.split()[0] for x in found_m) + '.', out, 'Medium', 'Check these tools. Remove them if they are not approved.', out)
    return G('No hacking tool or miner was found in the installed programs or in the PATH.', out)

@check('End-of-life software')
def _():
    pk = get_packages()
    hits = []
    for n, v in pk.items():
        if re.match(r'^python2(\.7)?(-minimal)?$', n):
            hits.append((n, v, 'Python 2 ended in 2020'))
        elif re.match(r'^(php5|php7\.[0-3])(-cli|-fpm|-common|-cgi)?$|^libapache2-mod-php(5|7\.[0-3])', n):
            hits.append((n, v, 'PHP 5.x and 7.0-7.3 are out of support'))
        elif re.match(r'^mysql-(server|community-server)(-5\.[56])?$', n) and re.match(r'^(5\.[56]|1:5\.[56])', v) or re.match(r'^mysql-server-5\.[56]$', n):
            hits.append((n, v, 'MySQL 5.5/5.6 are out of support'))
        elif n in ('apache2', 'httpd', 'apache2-bin') and v.startswith(('2.2', '1:2.2')):
            hits.append((n, v, 'Apache 2.2 is out of support'))
        elif re.match(r'^(libssl1\.0\.\d|openssl1\.0)', n) or (n == 'openssl' and v.startswith(('1.0.', '0.9.'))):
            hits.append((n, v, 'OpenSSL 1.0.x is out of support'))
        elif re.match(r'^(openjdk-[67]-|java-1\.[67]\.0)', n):
            hits.append((n, v, 'Java 6/7 are out of support'))
        elif re.match(r'^tomcat[678]$|^tomcat[678]-', n):
            hits.append((n, v, 'Tomcat 6/7/8 are out of support'))
        elif re.match(r'^ruby(1\.[89]|2\.[0-4])', n):
            hits.append((n, v, 'This Ruby version is out of support'))
        elif n == 'samba' and v.startswith(('3.', '2:3.')):
            hits.append((n, v, 'Samba 3.x is out of support'))
    for p in ('/usr/bin/python2', '/usr/bin/python2.7'):
        if exists(p) and not any(h[0].startswith('python2') for h in hits):
            hits.append((p, '', 'Python 2 ended in 2020'))
    hits = [h for h in hits if not approved(h[0], APPROVED_SOFTWARE)]
    out = join_or(['%s %s   (%s)' % h for h in hits], '(none found)')
    if hits:
        return B('End-of-life software found: ' + ', '.join(sorted(set(h[0] for h in hits))[:8]) + '.', out, 'Medium', 'Upgrade or remove this software. Old versions no longer get security fixes.', out)
    return G('No end-of-life runtime or server package (Python 2, PHP 5/7.0-7.3, MySQL 5.5/5.6, Java 6/7, Tomcat 6-8, OpenSSL 1.0, Apache 2.2) was found.', '(package list checked)')

def _log4j_sev(v):
    try:
        t = tuple(int(x) for x in re.findall(r'\d+', v)[:3])
        while len(t) < 3:
            t += (0,)
    except Exception:
        return None
    if t[0] != 2:
        return None
    if t[1] == 3:
        return 'Critical' if t[2] < 2 else None
    if t[1] == 12:
        return 'Critical' if t[2] < 2 else None
    if t[1] < 15:
        return 'Critical'
    if t[1] in (15, 16):
        return 'High'
    if t[1] == 17 and t[2] == 0:
        return 'Low'
    return None

@check('Software with known flaws (Log4Shell, Shellshock)')
def _():
    fs = scan_fs()
    bad, sevs, ev = [], [], []
    for p in fs.log4j:
        m = re.search(r'log4j-core-(\d+(?:\.\d+){1,2})', os.path.basename(p))
        if m:
            sv = _log4j_sev(m.group(1))
            ev.append(p + '  (version ' + m.group(1) + ')')
            if sv:
                bad.append('Apache Log4j ' + m.group(1) + ' at ' + p + ' may be exposed to Log4Shell (CVE-2021-44228) and related flaws'); sevs.append(sv)
    shell = ''
    rc, o = run(['env', 'x=() { :;}; echo SHELLSHOCK_VULNERABLE', 'bash', '-c', 'echo test'], 10)
    if 'SHELLSHOCK_VULNERABLE' in o:
        bad.append('bash is vulnerable to Shellshock (CVE-2014-6271)'); sevs.append('Critical')
    ev.append('Shellshock test: ' + ('VULNERABLE' if 'SHELLSHOCK_VULNERABLE' in o else 'not vulnerable'))
    ev.append('Log4j jar files found: ' + str(len(fs.log4j)))
    out = '\n'.join(ev)
    if bad:
        return B('; '.join(bad) + '.', out, worst(sevs), 'Update Log4j to 2.17.1 or newer (or 2.12.4 / 2.3.2 for old Java), update bash, and restart the services that use them. (A jar with the JndiLookup class removed is not exposed; the script cannot see inside jars.)', '\n'.join(bad))
    return G('No outdated Log4j jar and no Shellshock flaw was found.', out)

DB_PORTS = {1433: ('MSSQL', 'High'), 1521: ('Oracle DB', 'High'), 2049: ('NFS', 'Medium'), 2375: ('Docker API without TLS', 'Critical'), 3306: ('MySQL/MariaDB', 'High'),
            5432: ('PostgreSQL', 'High'), 5601: ('Kibana', 'High'), 5672: ('RabbitMQ', 'Medium'), 5984: ('CouchDB', 'High'), 6379: ('Redis', 'High'), 8086: ('InfluxDB', 'High'),
            8500: ('Consul', 'High'), 9042: ('Cassandra', 'High'), 9092: ('Kafka', 'High'), 9200: ('Elasticsearch', 'High'), 9300: ('Elasticsearch', 'High'), 10250: ('Kubelet', 'High'),
            11211: ('Memcached', 'High'), 15672: ('RabbitMQ web', 'Medium'), 27017: ('MongoDB', 'High'), 27018: ('MongoDB', 'High'), 2181: ('ZooKeeper', 'High'), 873: ('rsync', 'Medium'), 111: ('rpcbind', 'Low')}

@check('Database and admin services open to the network')
def _():
    hits, sevs = [], []
    for l in listeners():
        if l['external'] and l['port'] in DB_PORTS:
            name, sv = DB_PORTS[l['port']]
            hits.append('%s (port %d/%s on %s, process: %s)' % (name, l['port'], l['proto'], l['addr'], l['proc'] or '?')); sevs.append(sv)
    out = join_or(hits, '(none)')
    if hits:
        return B(str(len(hits)) + ' database or admin service(s) accept connections from the network: ' + ', '.join(sorted(set(h.split(' (')[0] for h in hits))) + '.', out, worst(sevs),
                 'Bind these services to 127.0.0.1 (or a private management address) and allow only the application servers in the firewall. Use TLS and strong authentication.', out)
    return G('No database or admin service (MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Docker API, etc.) is open to the network.', out)

@check('Persistence tricks (shell startup, PAM, SSH keys and rc files)')
def _():
    bad, sevs, ev = [], [], []
    files = ['/etc/profile', '/etc/bash.bashrc', '/etc/bashrc', '/etc/zsh/zshrc', '/etc/rc.local', '/etc/ssh/sshrc'] + glob_files('/etc/profile.d/*') + glob_files('/etc/update-motd.d/*')
    for user, home in user_homes():
        files += [home + '/' + r for r in ('.bashrc', '.profile', '.bash_profile', '.bash_login', '.bash_logout', '.zshrc', '.zprofile', '.ssh/rc')]
    for f in files:
        if not os.path.isfile(f):
            continue
        for i, l in enumerate(lines_of(f), 1):
            s = l.strip()
            if s and not s.startswith('#') and suspicious_text(s):
                bad.append('%s line %d: %s' % (f, i, short(s, 100))); sevs.append('High')
                break
    for user, home in user_homes():
        for rc in (home + '/.ssh/rc',):
            if exists(rc):
                bad.append(rc + ' exists (it runs at every SSH login of ' + user + ')'); sevs.append('Medium')
        d = home + '/.ssh'
        ak = d + '/authorized_keys'
        try:
            if os.path.isdir(d) and (os.stat(d).st_mode & 0o022):
                bad.append(d + ' can be changed by other users (' + oct(stat.S_IMODE(os.stat(d).st_mode)) + ')'); sevs.append('High')
            if exists(ak):
                if os.stat(ak).st_mode & 0o022:
                    bad.append(ak + ' can be changed by other users (' + oct(stat.S_IMODE(os.stat(ak).st_mode)) + ')'); sevs.append('High')
                n = len([x for x in lines_of(ak) if x.strip() and not x.startswith('#')])
                ev.append('%s: %d authorized key(s)' % (ak, n))
        except Exception:
            pass
    for f in glob_files('/etc/pam.d/*'):
        for l in active_lines(f):
            if re.match(r'auth\s+sufficient\s+pam_permit\.so', l):
                bad.append(f + ': "' + l + '" lets EVERYONE log in without a password'); sevs.append('Critical')
            m = re.match(r'(auth|account|session|password)\s+(\S+|\[[^\]]*\])\s+(/\S+\.so)', l)
            if m and not m.group(3).startswith(('/lib', '/usr/lib')):
                bad.append(f + ': PAM module loaded from an unusual path (' + m.group(3) + ')'); sevs.append('High')
            if re.match(r'(auth|session)\s+\S+\s+pam_exec\.so', l):
                bad.append(f + ': pam_exec runs a program at login (' + short(l, 80) + ')'); sevs.append('Medium')
    for f in ('/etc/ssh/sshrc',):
        if exists(f):
            bad.append(f + ' exists (it runs at every SSH login)'); sevs.append('Medium')
    out = join_or(ev, '(no authorized_keys files)') + '\n\nFindings:\n' + join_or(bad, '(none)')
    if bad:
        return B(str(len(bad)) + ' persistence indicator(s): ' + '; '.join(short(x, 95) for x in bad[:3]) + ('...' if len(bad) > 3 else '') + '.', out, worst(sevs),
                 'Check these entries. Remove the ones that are not approved, restore the right permissions, and investigate how they were created.', '\n'.join(bad[:15]))
    return G('No suspicious shell-startup line, PAM backdoor or unsafe SSH key file was found.', out)

@check('Files that may hold passwords (names only)')
def _():
    fs = scan_fs()
    hits = fs.pw_names
    out = join_or(hits, '(none found)', 15)
    if hits:
        return B(str(len(hits)) + ' file(s) in the user, web or temp folders have names that suggest stored passwords. (File contents were NOT read.)', out, 'Low',
                 'Keep passwords in a password manager, not in plain files. Delete these files after moving the passwords.', '\n'.join(hits[:15]))
    return G('No file name in the user, web or temp folders suggests stored passwords.', out)

# =============================================================================
# REPORT (same look as the Windows report)
# =============================================================================
CSS_TEXT = r'''*{-webkit-print-color-adjust:exact;print-color-adjust:exact;box-sizing:border-box}
body{font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#1F2A37;margin:0;line-height:1.45}
h1{font-size:19px;color:#10294B;margin:0 0 8px;page-break-after:avoid}
h2{font-size:14px;color:#10294B;margin:16px 0 6px;page-break-after:avoid}
p{margin:0 0 8px}
.sec{margin-top:7mm}
.cover{page:cover;height:296mm;position:relative}
.ctop{background:#10294B;height:172mm;padding:34mm 16mm 0 16mm;color:#fff}
.ctag{font-size:9.5px;font-weight:bold;letter-spacing:1.5px;color:#9FB3CF;margin-bottom:12mm}
.ctitle{font-size:34px;font-weight:bold;line-height:1.2;margin-bottom:6mm}
.csub{font-size:13px;color:#CFDAEA}
.cstripe{height:2mm;background:#2F6DB5}
.cbody{padding:10mm 16mm 0 16mm}
.clogo{margin-bottom:6mm}
.logo{height:20mm}
.crow{display:flex;border-bottom:1px solid #D5DBE5;padding:9px 0}
.crow .l{width:42mm;font-size:10px;color:#6B7A90;letter-spacing:.5px}
.crow .v{font-size:12px;font-weight:bold;color:#10294B}
.cnote{font-size:9px;color:#6B7A90;margin-top:12mm}
.stats{display:flex;gap:10px;margin:10px 0 14px}
.stat{flex:1;background:#F3F5F8;border-top:4px solid #10294B;text-align:center;padding:12px 4px}
.stat b{display:block;font-size:28px;line-height:1.1;color:#10294B}
.stat span{font-size:8.5px;letter-spacing:1px;color:#5B6B80;font-weight:bold}
.stat.c{border-top-color:#8B0000}.stat.c b{color:#8B0000}
.stat.h{border-top-color:#C62828}.stat.h b{color:#C62828}
.stat.m{border-top-color:#E67E00}.stat.m b{color:#E67E00}
.stat.l{border-top-color:#2F6DB5}.stat.l b{color:#2F6DB5}
table.t{border-collapse:collapse;width:100%;margin:6px 0 10px;font-size:10px}
table.t th{background:#10294B;color:#fff;text-align:left;padding:7px 8px;font-size:10px}
table.t td{padding:6px 8px;border-bottom:1px solid #E1E6EE;vertical-align:top}
table.t tr:nth-child(even) td{background:#F6F8FB}
table.t tr{page-break-inside:avoid}
table.t td.id{font-weight:bold;white-space:nowrap}
table.t td.nm{font-weight:bold}
table.fd th:nth-child(1){width:9%}
table.fd th:nth-child(2){width:17%}
table.fd th:nth-child(3){width:11%}
table.fd th:nth-child(5){width:24%}
table.fd tr.sCRITICAL td:first-child{border-left:4px solid #8B0000}
table.fd tr.sHIGH td:first-child{border-left:4px solid #C62828}
table.fd tr.sMEDIUM td:first-child{border-left:4px solid #E67E00}
table.fd tr.sLOW td:first-child{border-left:4px solid #2F6DB5}
.pill{display:inline-block;color:#fff;font-weight:bold;font-size:8px;letter-spacing:.5px;padding:4px 0;width:58px;text-align:center;border-radius:2px}
.pill.CRITICAL{background:#8B0000}
.pill.HIGH{background:#C62828}
.pill.MEDIUM{background:#E67E00}
.pill.LOW{background:#2F6DB5}
.cnt{font-weight:bold}
.cnt.CRITICAL{color:#8B0000}
.cnt.HIGH{color:#C62828}
.cnt.MEDIUM{color:#E67E00}
.cnt.LOW{color:#2F6DB5}
table.info{width:100%;border-collapse:collapse;background:#F3F5F8;border-left:4px solid #10294B;margin:8px 0 10px}
table.info td{padding:6px 10px;font-size:10.5px;border:0}
table.info td.l{font-weight:bold;width:17%}
.note{font-size:9px;color:#5B6B80;margin:4px 0 8px}
.key{display:flex;align-items:center;margin:5px 0}
.key .pill{margin-right:10px}
.ref{color:#2F6DB5;font-weight:bold;white-space:nowrap}
.pocs{display:flex;flex-wrap:wrap;gap:8px}
.poc{width:calc(50% - 4px);page-break-inside:avoid;break-inside:avoid}
.poc.wide{width:100%}
.ph{background:#2F6DB5;color:#fff;font-weight:bold;font-size:9px;padding:5px 8px}
.poc pre{background:#10294B;color:#DCE6F2;margin:0;padding:8px;font-family:Consolas,"Courier New",monospace;font-size:8.5px;white-space:pre-wrap;word-break:break-word;line-height:1.4}
@page cover{margin:0}'''
LOGO_B64 = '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'

def esc(t):
    return _html.escape(str(t), quote=True)

def css_text(s):
    return re.sub(r'["\\\r\n]', '', s)

def get_evidence(text, mx=16):
    text = (text or '').replace('\r', '')
    if not text.strip():
        return '(no output)'
    ls = text.split('\n')
    if len(ls) <= mx:
        return '\n'.join(ls).strip()
    return '\n'.join(ls[:mx]) + '\n... (' + str(len(ls) - mx) + ' more lines not shown)'

def build_html(results, dev_name, ips, date_long, label, total_checks):
    sev_order = SEV_RANK
    bads = [r for r in results if r['Status'] == 'BAD']
    not_rows = [r for r in results if r['Status'] == 'NOT CHECKED']
    n_not = len(not_rows)
    listed = sorted([r for r in bads if r['Sev'] in sev_order], key=lambda r: (sev_order[r['Sev']], r['Num']))
    cnt = {k: len([r for r in listed if r['Sev'] == k]) for k in sev_order}
    n_total = len(listed)
    if DEVICE_PREFIX:
        prefix = DEVICE_PREFIX.upper()
    else:
        pn = re.sub(r'[^A-Za-z0-9]', '', F.hostname.split('-')[-1]).upper()
        if len(pn) > 4:
            pn = pn[:3]
        prefix = pn or 'EP'
    items = []
    for k, r in enumerate(listed, 1):
        items.append({'Id': '%s-%02d' % (prefix, k), 'Poc': k, 'R': r})
    os_text = F.os_name + ' (kernel ' + F.kernel + ')'
    model_text = F.model
    ips_t = ips or '-'

    logo_bytes = None
    lf = os.path.join(SCRIPT_DIR, 'logo.png')
    if not os.path.isfile(lf):
        lf = os.path.join(os.path.dirname(SCRIPT_DIR), 'logo.png')
    if os.path.isfile(lf):
        try:
            logo_bytes = open(lf, 'rb').read()
        except Exception:
            logo_bytes = None
    if not logo_bytes:
        try:
            logo_bytes = base64.b64decode(LOGO_B64)
        except Exception:
            logo_bytes = None
    logo_html = ('<img class="logo" src="data:image/png;base64,' + base64.b64encode(logo_bytes).decode('ascii') + '" alt="logo">') if logo_bytes else ''
    conf_word = (CLASSIFICATION.split('-')[0].strip().upper()) or 'CONFIDENTIAL'

    hdr_bg = 'linear-gradient(to bottom,#10294B 0,#10294B 11mm,transparent 11mm)'
    hdr_l = css_text(PREPARED_BY + '  |  Endpoint Security Assessment Report')
    ftr_l = css_text('Prepared by ' + PREPARED_BY)
    page_css = ('@page{size:A4;margin:20mm 15mm 18mm 15mm;'
                '@top-left-corner{content:"";background:' + hdr_bg + '}'
                '@top-left{content:"' + hdr_l + '";background:' + hdr_bg + ';color:#fff;font-size:9px;font-weight:bold;vertical-align:top;padding-top:3.6mm;font-family:Arial,sans-serif}'
                '@top-center{content:"";background:' + hdr_bg + '}'
                '@top-right{content:"' + conf_word + '";background:' + hdr_bg + ';color:#C9D6EA;font-size:9px;text-align:right;vertical-align:top;padding-top:3.6mm;font-family:Arial,sans-serif}'
                '@top-right-corner{content:"";background:' + hdr_bg + '}'
                '@bottom-left{content:"' + ftr_l + '";font-size:9px;color:#5B7BA6;border-top:0.5pt solid #C8D0DC;padding-top:4px;width:50%;font-family:Arial,sans-serif}'
                '@bottom-right{content:"Page " counter(page);font-size:9px;color:#5B7BA6;text-align:right;border-top:0.5pt solid #C8D0DC;padding-top:4px;width:50%;font-family:Arial,sans-serif}}'
                '@page cover{@top-left{content:none}}')

    client_val = ips_t
    if label:
        client_val = label + ' (' + ips_t + ')'
    elif CLIENT_NAME:
        client_val = CLIENT_NAME + ' (' + ips_t + ')'
    dev = dev_name
    if label:
        dev = dev_name + ' (' + label + ')'

    exec_html = esc('One Linux endpoint (' + dev + ', ' + ips_t + ') was assessed on ' + date_long + '.')
    if n_total == 0:
        exec_html += ' No issues were found.'
    else:
        pp = ['<b>%d %s</b>' % (cnt[k], k) for k in ('Critical', 'High', 'Medium', 'Low') if cnt[k] > 0]
        exec_html += ' A total of <b>' + str(n_total) + ' issues</b> were found: ' + ', '.join(pp) + '. Fix Critical and High issues first.'
        top = [it['R']['Name'] for it in items if it['R']['Sev'] in ('Critical', 'High')]
        if top:
            exec_html += ' The Critical and High issues are: ' + esc('; '.join(top)) + '.'
    note_parts = ['Severity is rated by the impact of the issue on that endpoint. Every issue is shown with its proof (PoC).']
    if n_not > 0:
        note_parts.append(str(n_not) + ' check(s) could not be completed (listed below).')
    note_text = ' '.join(note_parts)
    ip2 = ['<b class="cnt %s">%d %s</b>' % (k.upper(), cnt[k], k) for k in ('Critical', 'High', 'Medium', 'Low') if cnt[k] > 0]
    issues_html = '0' if not ip2 else '<b>' + str(n_total) + '</b> (' + ', '.join(ip2) + ')'

    h = []
    A = h.append
    A('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Endpoint Security Assessment Report</title><style>' + CSS_TEXT + page_css + '</style></head><body>')
    A('<div class="cover">')
    A('<div class="ctop"><div class="ctag">VAPT &nbsp;|&nbsp; ENDPOINT AUDIT</div><div class="ctitle">Endpoint Security<br>Assessment Report</div><div class="csub">Linux endpoint vulnerability assessment &ndash; 1 device</div></div>')
    A('<div class="cstripe"></div>')
    A('<div class="cbody">')
    if SHOW_LOGO and logo_html:
        A('<div class="clogo">' + logo_html + '</div>')
    A('<div class="crow"><div class="l">CLIENT</div><div class="v">' + esc(client_val) + '</div></div>')
    A('<div class="crow"><div class="l">REPORT DATE</div><div class="v">' + date_long + '</div></div>')
    A('<div class="crow"><div class="l">ASSESSMENT DATE</div><div class="v">' + date_long + '</div></div>')
    A('<div class="crow"><div class="l">PREPARED BY</div><div class="v">' + esc(PREPARED_BY) + '</div></div>')
    A('<div class="crow"><div class="l">CLASSIFICATION</div><div class="v">' + esc(CLASSIFICATION) + '</div></div>')
    A('<div class="cnote">This report is confidential and intended only for the recipient named above.</div>')
    A('</div></div>')

    A('<div class="sec"><h1>1. Executive Summary</h1>')
    A('<p>' + exec_html + '</p>')
    A('<div class="stats"><div class="stat"><b>%d</b><span>TOTAL ISSUES</span></div><div class="stat c"><b>%d</b><span>CRITICAL</span></div><div class="stat h"><b>%d</b><span>HIGH</span></div><div class="stat m"><b>%d</b><span>MEDIUM</span></div><div class="stat l"><b>%d</b><span>LOW</span></div></div>' % (n_total, cnt['Critical'], cnt['High'], cnt['Medium'], cnt['Low']))
    A('</div>')

    A('<div class="sec"><h1>2. Scope and Results by Endpoint</h1>')
    A('<table class="t"><tr><th>Endpoint</th><th>IP Address</th><th>Operating System</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Total</th></tr>')
    A('<tr><td class="nm">%s</td><td>%s</td><td>%s</td><td class="cnt CRITICAL">%d</td><td class="cnt HIGH">%d</td><td class="cnt MEDIUM">%d</td><td class="cnt LOW">%d</td><td class="nm">%d</td></tr>' % (esc(dev), esc(ips_t), esc(os_text), cnt['Critical'], cnt['High'], cnt['Medium'], cnt['Low'], n_total))
    A('</table>')
    A('<div class="note"><b>Note:</b> ' + esc(note_text) + '</div>')
    if n_not > 0:
        A('<h2>Checks not completed</h2>')
        A('<table class="t"><tr><th>Check</th><th>Reason</th></tr>')
        for r in not_rows:
            A('<tr><td class="nm">' + esc(r['Name']) + '</td><td>' + esc(r['Finding']) + '</td></tr>')
        A('</table>')
        A('<div class="note">These checks are NOT counted as issues. A re-check with full administrator (root) rights is advised.</div>')
    A('<h2>Severity key</h2>')
    A('<div class="key"><span class="pill CRITICAL">CRITICAL</span> Active attack signs, or a weakness that gives full control at once. Fix immediately.</div>')
    A('<div class="key"><span class="pill HIGH">HIGH</span> Can lead to data theft, system takeover or loss. Fix first.</div>')
    A('<div class="key"><span class="pill MEDIUM">MEDIUM</span> Weakens security or helps an attacker. Fix after High issues.</div>')
    A('<div class="key"><span class="pill LOW">LOW</span> Small risk or best-practice gap. Fix when convenient.</div>')
    A('</div>')

    A('<div class="sec"><h1>3. Summary of All Findings</h1>')
    if n_total == 0:
        A('<p>No issues were found on this endpoint.</p>')
    else:
        A('<table class="t"><tr><th>No.</th><th>Device</th><th>Issue</th><th>Severity</th></tr>')
        for it in items:
            sv = it['R']['Sev'].upper()
            A('<tr><td class="id">%s</td><td>%s</td><td>%s</td><td><span class="pill %s">%s</span></td></tr>' % (it['Id'], esc(dev), esc(it['R']['Name']), sv, sv))
        A('</table>')
    A('</div>')

    A('<div class="sec"><h1>Endpoint: ' + esc(dev) + '</h1>')
    A('<table class="info"><tr><td class="l">IP Address</td><td>%s</td><td class="l">Operating System</td><td>%s</td></tr><tr><td class="l">Model</td><td>%s</td><td class="l">Issues Found</td><td>%s</td></tr></table>' % (esc(ips_t), esc(os_text), esc(model_text), issues_html))
    if n_total > 0:
        A('<table class="t fd"><tr><th>No.</th><th>Finding</th><th>Severity</th><th>Description</th><th>Recommendation</th></tr>')
        for it in items:
            r = it['R']
            sv = r['Sev'].upper()
            desc = esc(r['Finding']) + ' <span class="ref">[PoC-' + str(it['Poc']) + ']</span>'
            A('<tr class="s%s"><td class="id">%s</td><td class="nm">%s</td><td><span class="pill %s">%s</span></td><td>%s</td><td>%s</td></tr>' % (sv, it['Id'], esc(r['Name']), sv, sv, desc, esc(r['Fix'])))
        A('</table>')
    A('<div class="note"><b>Note:</b> ' + esc(note_text) + '</div>')
    if n_total > 0:
        A('<h2>Proof of Concept (key evidence from the scan)</h2>')
        A('<div class="pocs">')
        for it in items:
            pt = it['R']['Poc'] or it['R']['Output']
            ev = get_evidence(str(pt), 18)
            mx = max(len(x) for x in ev.split('\n'))
            wide = ' wide' if mx > 44 else ''
            A('<div class="poc%s"><div class="ph">PoC-%d &nbsp;|&nbsp; %s &nbsp;|&nbsp; %s</div><pre>%s</pre></div>' % (wide, it['Poc'], it['Id'], esc(it['R']['Name']), esc(ev)))
        A('</div>')
    A('</div></body></html>')
    return '\n'.join(h), {'good': len([r for r in results if r['Status'] == 'GOOD']), 'bad': len(bads), 'not': n_not, 'listed': n_total, 'cnt': cnt}

def find_browser():
    for n in ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'microsoft-edge-stable', 'chrome', 'brave-browser'):
        p = which(n)
        if p:
            return p
    for p in ('/opt/google/chrome/chrome', '/opt/microsoft/msedge/msedge', '/snap/bin/chromium', '/usr/lib/chromium/chromium', '/usr/lib64/chromium-browser/chromium-browser'):
        if exists(p):
            return p
    return None

def make_pdf(html_path, pdf_path):
    b = find_browser()
    if not b:
        return False
    import tempfile
    tmp = tempfile.mkdtemp(prefix='pdfprofile_')
    try:
        cmd = [b, '--headless', '--disable-gpu', '--no-sandbox', '--no-pdf-header-footer', '--disable-dev-shm-usage', '--user-data-dir=' + tmp, '--print-to-pdf=' + pdf_path, 'file://' + html_path]
        run(cmd, 120)
        for _i in range(30):
            if exists(pdf_path) and os.path.getsize(pdf_path) > 1000:
                break
            time.sleep(1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return exists(pdf_path) and os.path.getsize(pdf_path) > 1000

# =============================================================================
# MAIN
# =============================================================================
def reexec_as_root():
    if os.geteuid() == 0:
        return
    args = [SCRIPT_PATH] + sys.argv[1:]
    print('This check needs administrator (root) rights to read everything. Asking for them now ...')
    if which('sudo'):
        os.execvp('sudo', ['sudo', sys.executable] + args)
    if which('pkexec') and os.environ.get('DISPLAY'):
        os.execvp('pkexec', ['pkexec', 'env', 'DISPLAY=' + os.environ.get('DISPLAY', ''), 'XAUTHORITY=' + os.environ.get('XAUTHORITY', ''), sys.executable] + args)
    if which('su'):
        os.execvp('su', ['su', '-c', ' '.join("'" + a.replace("'", "'\\''") + "'" for a in [sys.executable] + args)])
    print('sudo was not found. Please run this as root:  su -c "python3 ' + SCRIPT_PATH + '"')
    if not sys.stdin.isatty():
        print('(No terminal is attached. Over SSH use:  ssh -t user@host)')
    sys.exit(1)

def open_in_terminal():
    """Double-click case: no terminal attached. Open one and run again inside it."""
    if sys.stdin.isatty() or '--in-terminal' in sys.argv:
        return
    if not (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY')):
        return
    cmds = [('x-terminal-emulator', ['-e']), ('gnome-terminal', ['--']), ('konsole', ['-e']), ('xfce4-terminal', ['-x']), ('mate-terminal', ['-x']), ('lxterminal', ['-e']), ('xterm', ['-e'])]
    for t, a in cmds:
        p = which(t)
        if p:
            os.execvp(p, [p] + a + [sys.executable, SCRIPT_PATH, '--in-terminal'] + [x for x in sys.argv[1:] if x != '--in-terminal'])

def ask_label():
    label = ''
    try:
        if sys.stdin.isatty():
            print('')
            print('Which system is this? Type a short name, for example: Front Office, Reception, Doctor Cabin 2, Accounts PC')
            label = input('System name (press Enter to skip): ').strip()
    except Exception:
        label = ''
    return label

GUI = '--gui' in sys.argv     # started by Run_EndpointCheck_GUI.sh (progress lines for the zenity progress bar)

def say(msg):
    if not GUI:
        print(msg)
        sys.stdout.flush()

def gui_progress(pct, text):
    if GUI:
        print(str(int(pct)))
        print('# ' + text.replace('\n', ' '))
        sys.stdout.flush()

def main():
    label = ''
    for a in sys.argv[1:]:
        if a.startswith('--label='):
            label = a[8:].strip()
    if GUI:
        if os.geteuid() != 0:
            print('# Administrator permission was not given. Nothing was checked.')
            sys.exit(3)
    else:
        open_in_terminal()
        reexec_as_root()
        say('Linux Endpoint Check  (read-only)')
        if not label:
            label = ask_label()
    label = re.sub(r'[\x00-\x1F]', '', label)[:60]
    label_file = re.sub(r'[^A-Za-z0-9]+', '_', label).strip('_')
    if label_file:
        label_file += '_'
    out_dir = os.path.dirname(SCRIPT_DIR) if os.path.basename(SCRIPT_DIR).lower() == 'linux' else SCRIPT_DIR
    try:
        t = os.path.join(out_dir, '.writetest')
        open(t, 'w').write('x')
        os.remove(t)
    except Exception:
        sd = os.environ.get('SUDO_USER')
        out_dir = (pwd.getpwnam(sd).pw_dir if sd and sd in [u.pw_name for u in pwd.getpwall()] else '/tmp')
    load_facts()
    ips = ', '.join(get_ips())
    base = os.path.join(out_dir, 'EndpointReport_%s%s_%s' % (label_file, F.hostname, NOW.strftime('%Y%m%d_%H%M')))
    html_path, pdf_path = base + '.html', base + '.pdf'
    total = len(CHECKS)
    say('')
    say('Running %d checks on %s. This takes a few minutes ...' % (total, F.hostname))
    gui_progress(1, 'Starting ' + str(total) + ' checks on ' + F.hostname + ' ...')
    for i, (cat, name, fn) in enumerate(CHECKS, 1):
        say('[%d/%d] %s' % (i, total, name))
        gui_progress(2 + (i * 92.0 / total), '[%d/%d] %s' % (i, total, name))
        try:
            res = fn()
            if not res:
                res = N('This check returned no result.')
        except Exception as e:
            res = N('This check could not run.', repr(e))
        st, finding, output, sev, fix, poc = res
        if st == 'BAD' and not sev:
            sev = 'Medium'
        RESULTS.append({'Num': i, 'Cat': cat, 'Name': name, 'Status': st, 'Finding': finding, 'Output': output, 'Sev': sev, 'Fix': fix, 'Poc': poc})
    say('')
    date_long = NOW.strftime('%d %B %Y')
    page, stats = build_html(RESULTS, F.hostname, ips, date_long, label, total)
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(page)
    say('Making the PDF ...')
    gui_progress(96, 'Making the PDF report ...')
    ok = make_pdf(html_path, pdf_path)
    # give the files back to the person who owns the folder (we may run as root)
    try:
        st = os.stat(out_dir)
        for p in (html_path, pdf_path):
            if exists(p):
                os.chown(p, st.st_uid, st.st_gid)
    except Exception:
        pass
    say('')
    say('RESULT: GOOD %d | BAD %d | NOT CHECKED %d' % (stats['good'], stats['bad'], stats['not']))
    if ok:
        say('DONE. PDF saved here: ' + pdf_path)
    else:
        say('A PDF could not be made automatically (Chrome / Chromium / Edge is not installed here).')
        say('HTML report saved here: ' + html_path)
        say('Copy it to any PC, open it in Chrome or Edge, press Ctrl+P and choose Save as PDF.')
    say('')
    if GUI:
        gui_progress(100, 'Done. Issues: %d (GOOD %d, NOT CHECKED %d)' % (stats['listed'], stats['good'], stats['not']))
    if '--in-terminal' in sys.argv and not GUI:
        try:
            input('Press Enter to close')
        except Exception:
            pass

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nStopped.')
