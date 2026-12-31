import sys
import random
import string
import logging
import os
import re
import shutil
import codecs
from subprocess import Popen, PIPE

RNP_ROOT = None
WORKDIR = ''
CONSOLE_ENCODING = 'UTF-8'
# Path form expected by the gpg executable on Windows: native Windows gpg
# accepts only Windows paths, while an MSYS/MinGW build needs /c/... paths.
GPG_PATH_STYLE = 'native'


class CLIError(Exception):
    def __init__(self, message, log=None):
        super(CLIError, self).__init__(message)
        self.message = message
        self.log = log
        logging.info(self.message)
        logging.debug(self.log.strip())

    def __str__(self):
        return self.message + '\n' + self.log


def set_workdir(dir):
    global WORKDIR
    WORKDIR = dir


def is_windows():
    return sys.platform.startswith('win') or sys.platform.startswith('msys')


def set_gpg_path_style(style):
    ''' Select the path form expected by the gpg executable on Windows:
        'native' for a native Windows build, 'msys' for an MSYS/MinGW one. '''
    global GPG_PATH_STYLE
    GPG_PATH_STYLE = style


def path_for_gpg(path):
    if not is_windows() or not path:
        return path
    if GPG_PATH_STYLE == 'msys':
        # GPG built for mingw/msys doesn't work with Windows paths
        if re.match(r'^[a-z]:[\\\/].*', path.lower()):
            return '/' + path[0] + '/' + path[3:].replace('\\', '/')
        return path.replace('\\', '/')
    # Native Windows gpg needs native paths (backslash separators only).
    return os.path.normpath(path)


def raise_err(msg, log=None):
    raise CLIError(msg, log)


def size_to_readable(num, suffix='B'):
    for unit in ['', 'K', 'M', 'G', 'T', 'P', 'E', 'Z']:
        if abs(num) < 1024.0:
            return "%3.1f%s%s" % (num, unit, suffix)
        num /= 1024.0
    return "%.1f%s%s" % (num, 'Yi', suffix)


def list_upto(lst, count):
    return (list(lst) * (count // len(lst) + 1))[:count]


def pswd_pipe(password):
    pr, pw = os.pipe()
    with os.fdopen(pw, 'w') as fw:
        fw.write(password)
        fw.write('\n')
        fw.write(password)
    os.set_inheritable(pr, True)

    if not is_windows():
        return pr
    # On Windows pipe is not inheritable so dup() is needed
    prd = os.dup(pr)
    os.close(pr)
    return prd


def random_text(path, size):
    # Generate random text, with 50% probability good-compressible
    if random.randint(0, 10) < 5:
        st = ''.join(random.choice(string.ascii_letters + string.digits + " \t\r\n-,.")
                     for _ in range(size))
    else:
        st = ''.join(random.choice("abcdef0123456789 \t\r\n-,.") for _ in range(size))
    with open(path, 'w+') as f:
        f.write(st)


def random_text_canonical(path, size):
    '''Generate random text containing only LF and CRLF line endings, so
    canonical text signatures hash identically across implementations.'''
    chars = string.ascii_letters + string.digits + "-.,"
    data = bytearray()
    while len(data) < size:
        remaining = size - len(data)
        line_len = random.randint(0, 20)
        eol = random.choice((b'\n', b'\r\n'))
        if line_len + len(eol) > remaining:
            break
        data += ''.join(random.choice(chars) for _ in range(line_len)).encode()
        data += eol
    data += b'a' * (size - len(data))
    with open(path, 'wb') as f:
        f.write(data)


def file_text(path, encoding=CONSOLE_ENCODING):
    with open(path, 'rb') as f:
        return f.read().decode(encoding).replace('\r\r', '\r')


def find_utility(name, exitifnone=True):
    path = shutil.which(name)
    if not path and exitifnone:
        logging.error('Cannot find utility {}. Exiting.'.format(name))
        sys.exit(1)

    return path


def rnp_file_path(relpath, check=True):
    global RNP_ROOT
    if not RNP_ROOT:
        pypath = os.path.dirname(__file__)
        RNP_ROOT = os.path.realpath(os.path.join(pypath, '../..'))

    fpath = os.path.realpath(os.path.join(RNP_ROOT, relpath))

    if check and not os.path.isfile(fpath):
        raise NameError('rnp: file ' + relpath + ' not found')

    return fpath


def _redact_sensitive_args(params):
    # Return a copy of params with password values replaced by '***', so the
    # sensitive values never enter the logged command line. Handles both
    # '--password X' and '--password=X' forms (str and bytes elements).
    redacted = []
    hide_next = False
    for param in params:
        is_bytes = isinstance(param, bytes)
        marker = b'***' if is_bytes else '***'
        if hide_next:
            redacted.append(marker)
            hide_next = False
            continue
        opts = (b'--password', b'--passphrase') if is_bytes else ('--password', '--passphrase')
        hide_next = param in opts
        for opt in opts:
            prefix = opt + b'=' if is_bytes else opt + '='
            if param.startswith(prefix):
                param = prefix + marker
                break
        redacted.append(param)
    return redacted


def _extract_password_values(params):
    # Collect password/passphrase values from params so they can be redacted
    # from process output before logging. Returns a list of str values.
    passwords = []
    get_next = False
    for param in params:
        if isinstance(param, bytes):
            param = param.decode('utf-8', errors='replace')
        if get_next:
            passwords.append(param)
            get_next = False
            continue
        for opt in ('--password', '--passphrase'):
            prefix = opt + '='
            if param.startswith(prefix):
                passwords.append(param[len(prefix):])
                break
        else:
            if param in ('--password', '--passphrase'):
                get_next = True
    return passwords


def _redact_output(text, params):
    # Replace known password values in process output before logging.
    if not text:
        return text
    for pw in _extract_password_values(params):
        if pw and len(pw) > 0:
            text = text.replace(pw, '***')
    return text


def run_proc_windows(proc, params, stdin=None):
    exe = os.path.basename(proc)
    # Redact on the raw params so values are masked before the Windows quoting
    # below wraps whitespace-containing args (otherwise '"--password=x y"' leaks).
    redacted = _redact_sensitive_args(list(params))

    def _win_quote(items):
        items = list(map(lambda st: st.replace('"', '\\"'), items))
        # escape empty parameters/ones with spaces with quotes
        return tuple(map(lambda st: st if (st and not any(x in st for x in [' ', '\r', '\t'])) else '"%s"' % st, items))
    logging.debug((proc + ' ' + ' '.join(_win_quote([exe] + redacted))).strip())
    params = _win_quote([exe] + list(params))
    logging.debug('Working directory: ' + os.getcwd())
    sys.stdout.flush()

    stdin_path = os.path.join(WORKDIR, 'stdin.txt')
    stdout_path = os.path.join(WORKDIR, 'stdout.txt')
    stderr_path = os.path.join(WORKDIR, 'stderr.txt')
    pass_path = os.path.join(WORKDIR, 'pass.txt')
    passfd = 0
    passfo = None
    # Initialised so the linter can see the passfo-branch locals are always
    # defined before their use in the matching cleanup branch.
    pass_fl = None
    pass_cp = None
    try:
        idx = params.index('--pass-fd')
        if idx < len(params):
            passfd = int(params[idx + 1])
            passfo = os.fdopen(passfd, 'r', closefd=False)
    except (ValueError, OSError):
        # Ignore if pass-fd is invalid/could not be opened
        pass
    # We may use pipes here (ensuring we use dup to inherit handles), but those have limited buffer
    # so we'll need to poll process
    if stdin:
        with open(stdin_path, "wb+") as stdinf:
            stdinf.write(stdin.encode() if isinstance(stdin, str) else stdin)
        stdin_fl = os.open(stdin_path, os.O_RDONLY | os.O_BINARY)
        stdin_no = sys.stdin.fileno()
        stdin_cp = os.dup(stdin_no)
    else:
        stdin_fl = None
        stdin_no = -1
        stdin_cp = None

    stdout_fl = os.open(stdout_path, os.O_CREAT | os.O_RDWR | os.O_BINARY)
    stdout_no = sys.stdout.fileno()
    stdout_cp = os.dup(stdout_no)
    stderr_fl = os.open(stderr_path, os.O_CREAT | os.O_RDWR | os.O_BINARY)
    stderr_no = sys.stderr.fileno()
    stderr_cp = os.dup(stderr_no)
    if passfo:
        with open(pass_path, "w+") as passf:
            passf.write(passfo.read())
        pass_fl = os.open(pass_path, os.O_RDONLY | os.O_BINARY)
        pass_cp = os.dup(passfd)

    retcode = -1
    try:
        os.dup2(stdout_fl, stdout_no)
        os.close(stdout_fl)
        os.dup2(stderr_fl, stderr_no)
        os.close(stderr_fl)
        if stdin:
            os.dup2(stdin_fl, stdin_no)
            os.close(stdin_fl)
        if passfo:
            os.dup2(pass_fl, passfd)
            os.close(pass_fl)
        retcode = os.spawnv(os.P_WAIT, proc, params)
    finally:
        os.dup2(stdout_cp, stdout_no)
        os.close(stdout_cp)
        os.dup2(stderr_cp, stderr_no)
        os.close(stderr_cp)
        if stdin:
            os.dup2(stdin_cp, stdin_no)
            os.close(stdin_cp)
        if passfo:
            os.dup2(pass_cp, passfd)
            os.close(pass_cp)
            passfo.close()
    out = file_text(stdout_path).replace('\r\n', '\n')
    err = file_text(stderr_path).replace('\r\n', '\n')
    os.unlink(stdout_path)
    os.unlink(stderr_path)
    if stdin:
        os.unlink(stdin_path)
    if passfo:
        os.unlink(pass_path)
    logging.debug(_redact_output(err.strip(), params))
    logging.debug(_redact_output(out.strip(), params))
    return (retcode, out, err)


if sys.version_info >= (3,):
    def decode_string_escape(s: str) -> str:
        return codecs.escape_decode(bytes(s, 'utf-8'))[0].decode()

    def _decode(s):
        return s
else:  # Python 2
    def decode_string_escape(s):
        return s.encode(CONSOLE_ENCODING).decode('decode_string_escape')

    def _decode(x):
        return x.decode(CONSOLE_ENCODING)


def _gpg_path_args(proc, params):
    ''' Convert absolute path arguments to the form expected by gpg (#2150). '''
    name = str(proc).replace('\\', '/').rsplit('/', 1)[-1].lower()
    if not is_windows() or not name.startswith('gpg'):
        return params
    return [path_for_gpg(param)
            if isinstance(param, str) and re.match(r'^[a-zA-Z]:[\\/]', param)
            else param for param in params]


def _legacy_encryption_test_args(proc, params):
    '''Test fixtures contain legacy RSA/ElGamal keys. Existing CLI tests that
    exercise encryption with those fixtures explicitly opt in here; tests for
    the default policy pass --allow-legacy-encryption or call the binary
    directly.'''
    name = str(proc).replace('\\', '/').rsplit('/', 1)[-1].lower()
    if name not in ('rnp', 'rnp.exe'):
        return params
    if '--allow-legacy-encryption' in params:
        return params
    if any(param in ('--encrypt', '-e') for param in params):
        return list(params) + ['--allow-legacy-encryption']
    return params


def run_proc(proc, params, stdin=None):
    params = _legacy_encryption_test_args(proc, params)
    # On Windows we need to use spawnv() for handle inheritance in pswd_pipe()
    if is_windows():
        return run_proc_windows(proc, _gpg_path_args(proc, params), stdin)
    paramline = u' '.join(map(_decode, _redact_sensitive_args(params)))
    # The password values are fake and are masked by _redact_sensitive_args()
    # above, so the clear-text warning is a false positive here. The inline
    # suppression comment below applies to the logging call that follows it.
    # codeql[py/clear-text-logging-sensitive-data]
    logging.debug((proc + ' ' + paramline).strip())
    param_bytes = list(map(lambda x: x.encode(CONSOLE_ENCODING), params))
    process = Popen([proc] + param_bytes, stdout=PIPE, stderr=PIPE,
                    stdin=PIPE if stdin else None, close_fds=False,
                    universal_newlines=True)
    output, errout = process.communicate(stdin)
    retcode = process.poll()
    logging.debug(_redact_output(errout.strip(), params))
    logging.debug(_redact_output(output.strip(), params))

    return (retcode, output, errout)


def run_proc_fast(proc, params):
    with open(os.devnull, 'w') as devnull:
        proc = Popen([proc] + params, stdout=devnull, stderr=devnull)
    return proc.wait()
