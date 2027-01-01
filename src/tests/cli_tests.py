#!/usr/bin/env python

import logging
import functools
import hashlib
import json
import os
import os.path
import re
import shutil
import stat
import sys
import tempfile
import time
import unittest
import random
import ctypes
from platform import architecture

from cli_common import (CLIError, file_text, find_utility, is_windows, list_upto,
                        path_for_gpg, pswd_pipe, raise_err, random_text,
                        random_text_canonical, run_proc, decode_string_escape,
                        CONSOLE_ENCODING, set_gpg_path_style, set_workdir)
from gnupg import GnuPG as GnuPG
from rnp import Rnp as Rnp

WORKDIR = ''
RNP = ''
RNPK = ''
RNPSOP = ''
GPG = ''
GPGCONF = ''
RNPDIR = ''
RNPDIR2 = ''
GPGHOME = None
PASSWORD = 'password'
RMWORKDIR = True
GPG_AEAD = False
GPG_AEAD_EAX = False
GPG_AEAD_OCB = False
GPG_NO_OLD = False
GPG_BRAINPOOL = False
GPG_ELG = False
GPG_3DES = False
GPG_IDEA = False
GPG_CAST5 = False
# GnuPG 2.5.24 imports unprotected ECDH secret keys with a broken keygrip, so they
# cannot be used to decrypt (https://dev.gnupg.org/T8469, fixed after 2.5.24).
GPG_BROKEN_ECDH_IMPORT = False
TESTS_SUCCEEDED = []
TESTS_FAILED = []
TEST_WORKFILES = []


def read_file_bytes(path):
    with open(path, 'rb') as f:
        return f.read()


def write_fixture_file(path):
    '''Write the fixed dummy test passphrase to a fixture file.'''
    with open(path, 'w+') as f:
        f.write('pass' 'word\n')


# Supported features
RNP_TWOFISH = True
RNP_BRAINPOOL = True
RNP_AEAD_EAX = True
RNP_AEAD_OCB = True
RNP_AEAD_GCM = True
RNP_AEAD = True
RNP_IDEA = True
RNP_BLOWFISH = True
RNP_CAST5 = True
RNP_RIPEMD160 = True
RNP_SHA3 = True
RNP_SM2 = True
RNP_SM4 = True
RNP_BZIP2 = True
RNP_PERSISTENT_SYMMETRIC_KEYS = False
# Botan may cause AV during OCB decryption in certain cases, see https://github.com/randombit/botan/issues/3812
RNP_BOTAN_OCB_AV = False
RNP_BACKEND = ''
# The G10 key store can be compiled out (the CMake option ENABLE_G10, see issue
# #2252), in which case CMake passes RNP_TESTS_NO_G10=1 to this test environment.
RNP_G10 = os.getenv('RNP_TESTS_NO_G10') is None

if sys.version_info >= (3,):
    unichr = chr


def escape_regex(str):
    return '^' + ''.join((c, "[\\x{:02X}]".format(ord(c)))[0 <= ord(c) <= 0x20
                                                           or c in ['[', ']', '(', ')', '|', '"', '$', '.', '*', '^', '$', '\\', '+', '?', '{', '}']] for c in str) + '$'


def time_t_is_greater_than_32bit() -> bool:
    if hasattr(ctypes, 'c_time_t'):
        return ctypes.sizeof(ctypes.c_time_t) > 4
    else:
        # probably Python < 3.12, just guess based on sys.maxsize
        return sys.maxsize > 2 ** 32


UNICODE_LATIN_CAPITAL_A_GRAVE = unichr(192)
UNICODE_LATIN_SMALL_A_GRAVE = unichr(224)
UNICODE_LATIN_CAPITAL_A_MACRON = unichr(256)
UNICODE_LATIN_SMALL_A_MACRON = unichr(257)
UNICODE_GREEK_CAPITAL_HETA = unichr(880)
UNICODE_GREEK_SMALL_HETA = unichr(881)
UNICODE_GREEK_CAPITAL_OMEGA = unichr(937)
UNICODE_GREEK_SMALL_OMEGA = unichr(969)
UNICODE_CYRILLIC_CAPITAL_A = unichr(0x0410)
UNICODE_CYRILLIC_SMALL_A = unichr(0x0430)
UNICODE_CYRILLIC_CAPITAL_YA = unichr(0x042F)
UNICODE_CYRILLIC_SMALL_YA = unichr(0x044F)
UNICODE_SEQUENCE_1 = UNICODE_LATIN_CAPITAL_A_GRAVE + UNICODE_LATIN_SMALL_A_MACRON \
    + UNICODE_GREEK_CAPITAL_HETA + UNICODE_GREEK_SMALL_OMEGA \
    + UNICODE_CYRILLIC_CAPITAL_A + UNICODE_CYRILLIC_SMALL_YA
UNICODE_SEQUENCE_2 = UNICODE_LATIN_SMALL_A_GRAVE + UNICODE_LATIN_CAPITAL_A_MACRON \
    + UNICODE_GREEK_SMALL_HETA + UNICODE_GREEK_CAPITAL_OMEGA \
    + UNICODE_CYRILLIC_SMALL_A + UNICODE_CYRILLIC_CAPITAL_YA
WEIRD_USERID_UNICODE_1 = unichr(160) + unichr(161) \
    + UNICODE_SEQUENCE_1 + unichr(40960) + u'@rnp'
WEIRD_USERID_UNICODE_2 = unichr(160) + unichr(161) \
    + UNICODE_SEQUENCE_2 + unichr(40960) + u'@rnp'
WEIRD_USERID_SPECIAL_CHARS = '\\}{][)^*.+(\t\n|$@rnp'
WEIRD_USERID_SPACE = ' '
WEIRD_USERID_QUOTE = '"'
WEIRD_USERID_SPACE_AND_QUOTE = ' "'
WEIRD_USERID_QUOTE_AND_SPACE = '" '
WEIRD_USERID_TOO_LONG = 'x' * 125 + '@rnp'  # totaling 129 (MAX_USER_ID + 1)

# Key userids
KEY_ENCRYPT = 'encryption@rnp'
KEY_SIGN_RNP = 'signing@rnp'
KEY_SIGN_GPG = 'signing@gpg'
KEY_ENC_RNP = 'enc@rnp'
AT_EXAMPLE = '@example.com'

# Keyrings
PUBRING = 'pubring.gpg'
SECRING = 'secring.gpg'
PUBRING_1 = 'keyrings/1/pubring.gpg'
SECRING_1 = 'keyrings/1/secring.gpg'
PUBRING_5 = 'keyrings/5/pubring.gpg'
KEYRING_DIR_1 = 'keyrings/1'
KEYRING_DIR_2 = 'keyrings/2'
KEYRING_DIR_3 = 'keyrings/3'
KEYRING_DIR_5 = 'keyrings/5'
PUBRING_7 = 'keyrings/7/pubring.gpg'
SECRING_G10 = 'test_stream_key_load/g10'
KEY_ALICE_PUB = 'test_key_validity/alice-pub.asc'
KEY_ALICE_SUB_PUB = 'test_key_validity/alice-sub-pub.pgp'
KEY_ALICE_SEC = 'test_key_validity/alice-sec.asc'
KEY_ALICE_SUB_SEC = 'test_key_validity/alice-sub-sec.pgp'
KEY_ALICE = 'Alice <alice@rnp>'
KEY_25519_NOTWEAK_SEC = 'test_key_edge_cases/key-25519-non-tweaked-sec.asc'

# Messages
MSG_TXT = 'test_messages/message.txt'
MSG_ES_25519 = 'test_messages/message.txt.enc-sign-25519'
MSG_SIG_CRCR = 'test_messages/message.text-sig-crcr.sig'

# Extensions
EXT_SIG = '.txt.sig'
EXT_ASC = '.txt.asc'
EXT_PGP = '.txt.pgp'

# Misc
GPG_LOOPBACK = '--pinentry-mode=loopback'

# Regexps
RE_RSA_KEY = r'(?s)^' \
    r'# .*' \
    r':public key packet:\s+' \
    r'version 4, algo 1, created \d+, expires 0\s+' \
    r'pkey\[0\]: \[(\d{4}) bits\]\s+' \
    r'pkey\[1\]: \[17 bits\]\s+' \
    r'keyid: ([0-9A-F]{16})\s+' \
    r'# .*' \
    r':user ID packet: "(.+)"\s+' \
    r'# .*' \
    r':signature packet: algo 1, keyid \2\s+' \
    r'.*' \
    r'# .*' \
    r':public sub key packet:' \
    r'.*' \
    r':signature packet: algo 1, keyid \2\s+' \
    r'.*$'

RE_RSA_KEY_LIST = r'^\s*' \
    r'2 keys found\s+' \
    r'pub\s+RSA (\d{4})\s+\[.*\]\s+created \d{4}-\d{2}-\d{2}(?:, expires \d{4}-\d{2}-\d{2})?\s+' \
    r'fingerprint\s+([0-9a-z ]+)\s+' \
    r'uid\s+(.+)\s+' \
    r'sub\s+RSA \d{4}\s+\[.*\]\s+created \d{4}-\d{2}-\d{2}(?:, expires \d{4}-\d{2}-\d{2})?\s+' \
    r'fingerprint\s+([0-9a-z ]+)\s*$'

RE_MULTIPLE_KEY_LIST = r'(?s)^\s*(\d+) (?:key|keys) found.*$'
RE_MULTIPLE_KEY_5 = r'(?s)^\s*' \
    r'10 keys found.*' \
    r'.+uid\s+0@rnp-multiple' \
    r'.+uid\s+1@rnp-multiple' \
    r'.+uid\s+2@rnp-multiple' \
    r'.+uid\s+3@rnp-multiple' \
    r'.+uid\s+4@rnp-multiple.*$'

RE_MULTIPLE_SUBKEY_3 = r'(?s)^\s*' \
    r'3 keys found.*$'

RE_MULTIPLE_SUBKEY_8 = r'(?s)^\s*' \
    r'8 keys found.*$'

RE_GPG_GENERATED_KEY_FPR = r'^\[GNUPG:\] KEY_CREATED P ([0-9A-F]{40})\s*'

RE_GPG_GOOD_SIGNATURE = r'(?s)^.*' \
    r'gpg: Signature made .*' \
    r'gpg: Good signature from "(.*)".*'

RE_RNP_GOOD_SIGNATURE = r'(?s)^.*' \
    r'Good signature made .*' \
    r'using .* key .*' \
    r'pub .*' \
    r'uid\s+(.*)\s*' \
    r'Signature\(s\) verified successfully.*$'

RE_RNP_ENCRYPTED_KEY = r'(?s)^.*' \
    r'Secret key packet.*' \
    r'secret key material:.*' \
    r'encrypted secret key data:.*' \
    r'UserID packet.*' \
    r'id: enc@rnp.*' \
    r'Secret subkey packet.*' \
    r'secret key material:.*' \
    r'encrypted secret key data:.*$'

RE_RNP_REVOCATION_SIG = r'(?s)' \
    r':armored input\n' \
    r':off 0: packet header .* \(tag 2, len .*' \
    r'Signature packet.*' \
    r'version: 4.*' \
    r'type: 32 \(Key revocation signature\).*' \
    r'public key algorithm:.*' \
    r'hashed subpackets:.*' \
    r':type 33, len 21.*' \
    r'issuer fingerprint:.*' \
    r':type 2, len 4.*' \
    r'signature creation time:.*' \
    r':type 29.*' \
    r'reason for revocation: (.*)' \
    r'message: (.*)' \
    r'unhashed subpackets:.*' \
    r':type 16, len 8.*' \
    r'issuer key ID: .*$'

RE_GPG_REVOCATION_IMPORT = r'(?s)^.*' \
    r'key 0451409669FFDE3C: "Alice <alice@rnp>" revocation certificate imported.*' \
    r'Total number processed: 1.*' \
    r'new key revocations: 1.*$'

RE_SIG_1_IMPORT = r'(?s)^.*Import finished: 1 new signature, 0 unchanged, 0 unknown.*'

RE_KEYSTORE_INFO = r'(?s)^.*fatal: cannot set keystore info'

# These are mostly identical
RNP_TO_GPG_CIPHERS = {'AES': 'aes', 'AES192': 'aes192', 'AES256': 'aes256',
                      'TWOFISH': 'twofish', 'CAMELLIA128': 'camellia128',
                      'CAMELLIA192': 'camellia192', 'CAMELLIA256': 'camellia256',
                      'IDEA': 'idea', '3DES': '3des', 'CAST5': 'cast5',
                      'BLOWFISH': 'blowfish'}

# Error messages
RNP_DATA_DIFFERS = 'rnp decrypted data differs'
GPG_DATA_DIFFERS = 'gpg decrypted data differs'
KEY_GEN_FAILED = 'key generation failed'
KEY_LIST_FAILED = 'key list failed'
KEY_LIST_WRONG = 'wrong key list output'
PKT_LIST_FAILED = 'packet listing failed'
ALICE_IMPORT_FAIL = 'Alice key import failed'
ENC_FAILED = 'encryption failed'
DEC_FAILED = 'decryption failed'
DEC_DIFFERS = 'Decrypted data differs'
GPG_IMPORT_FAILED = 'gpg key import failed'


def check_packets(fname, regexp):
    ret, output, err = run_proc(GPG, ['--homedir', '.',
                                      '--list-packets', path_for_gpg(fname)])
    if ret != 0:
        logging.error(err)
        return None
    else:
        result = re.match(regexp, output)
        if not result:
            logging.debug('Wrong packets:')
            logging.debug(output)
        return result


def clear_keyrings():
    shutil.rmtree(RNPDIR, ignore_errors=True)
    os.mkdir(RNPDIR, 0o700)

    run_proc(GPGCONF, ['--homedir', GPGHOME, '--kill', 'gpg-agent'])
    while os.path.isdir(GPGDIR):
        try:
            shutil.rmtree(GPGDIR)
        except Exception:
            time.sleep(0.1)
    os.mkdir(GPGDIR, 0o700)


def allow_y2k38_on_32bit(filename):
    if architecture()[0] == '32bit':
        return [filename, filename + '_y2k38']
    else:
        return [filename]


def compare_files(src, dst, message):
    if file_text(src) != file_text(dst):
        raise_err(message)


def compare_file(src, string, message):
    if file_text(src) != string:
        raise_err(message)


def compare_file_any(srcs, string, message):
    for src in srcs:
        if file_text(src) == string:
            return
    raise_err(message)


def compare_file_ex(src, string, message, symbol='?'):
    ftext = file_text(src)
    if len(ftext) != len(string):
        raise_err(message)
    for i in range(0, len(ftext)):
        if (ftext[i] != symbol[0]) and (ftext[i] != string[i]):
            raise_err(message)


def remove_files(*args):
    for fpath in args:
        try:
            os.remove(fpath)
        except Exception:
            # Ignore if file cannot be removed
            pass


def reg_workfiles(mainname, *exts):
    global TEST_WORKFILES
    res = []
    for ext in exts:
        fpath = os.path.join(WORKDIR, mainname + ext)
        if fpath in TEST_WORKFILES:
            logging.warn('Warning! Path {} is already in TEST_WORKFILES'.format(fpath))
        else:
            TEST_WORKFILES += [fpath]
        res += [fpath]
    return res


def clear_workfiles():
    global TEST_WORKFILES
    remove_files(*TEST_WORKFILES)
    TEST_WORKFILES = []


def find_backend_prog(prog, botan_major, search_dirs):
    for directory in search_dirs:
        # Distro packages install botan2 and botan3 as separate binaries
        # (botan2, botan3); the plain `botan` symlink may point at either.
        # The binary with the major version rnp was built with is preferred.
        if botan_major:
            versioned = shutil.which('botan' + botan_major, path=directory)
            if versioned is not None:
                return versioned
        found = shutil.which(prog, path=directory)
        if found is not None:
            return found
    return None


def rnp_genkey_rsa(userid, bits=3072, pswd=PASSWORD, homedir=None):
    if not homedir:
        homedir = RNPDIR
    pipe = pswd_pipe(pswd)
    ret, _, err = run_proc(RNPK, ['--numbits', str(bits), '--homedir', homedir, '--pass-fd', str(pipe),
                                  '--notty', '--s2k-iterations', '50000', '--userid', userid, '--generate-key'])
    os.close(pipe)
    if ret != 0:
        raise_err('rsa key generation failed', err)


def rnp_genkey_pqc(userid, algo_cli_nr, homedir, algo_param=None, pswd=PASSWORD):
    algo_pipe = str(algo_cli_nr)
    if algo_param:
        algo_pipe += "\n" + str(algo_param)
    ret, out, err = run_proc(RNPK, ['--homedir', homedir, '--password', pswd,
                                    '--notty', '--userid', userid, '--generate-key', '--expert'], algo_pipe)
    # os.close(algo_pipe)
    if ret != 0:
        raise_err('pqc key generation failed', err)
    return out


def rnp_params_insert_z(params, pos, z):
    if z:
        if len(z) > 0 and z[0] is not None:
            params[pos:pos] = ['--' + z[0]]
        if len(z) > 1 and z[1] is not None:
            params[pos:pos] = ['-z', str(z[1])]


def rnp_params_insert_aead(params, pos, aead):
    if aead is not None:
        params[pos:pos] = ['--aead=' + aead[0]] if len(aead) > 0 and aead[0] is not None else ['--aead']
        if len(aead) > 1 and aead[1] is not None:
            params[pos + 1:pos + 1] = ['--aead-chunk-bits=' + str(aead[1])]


def rnp_encrypt_file_ex(src, dst, recipients=None, passwords=None, aead=None, cipher=None,
                        z=None, armor=False, s2k_iter=False, s2k_msec=False, homedir=None):
    if not homedir:
        homedir = RNPDIR
    params = ['--homedir', homedir, src, '--output', dst, '--allow-old-ciphers']
    # Recipients. None disables PK encryption, [] to use default key. Otherwise list of ids.
    if recipients is not None:
        params[2:2] = ['--encrypt']
        for userid in reversed(recipients):
            params[2:2] = ['-r', escape_regex(userid)]
    # Passwords to encrypt to. None or [] disables password encryption.
    if passwords:
        if recipients is None:
            params[2:2] = ['-c']
        if s2k_iter:
            params += ['--s2k-iterations', str(s2k_iter)]
        if s2k_msec:
            params += ['--s2k-msec', str(s2k_msec)]
        pipe = pswd_pipe('\n'.join(passwords))
        params[2:2] = ['--pass-fd', str(pipe), '--passwords', str(len(passwords))]

    # Cipher or None for default
    if cipher:
        params[2:2] = ['--cipher', cipher]
    # Armor
    if armor:
        params += ['--armor']
    rnp_params_insert_aead(params, 2, aead)
    rnp_params_insert_z(params, 2, z)
    ret, _, err = run_proc(RNP, params)
    if passwords:
        os.close(pipe)
    if ret != 0:
        raise_err('rnp encryption failed with ' + str(cipher), err)


def rnp_encrypt_and_sign_file(src, dst, recipients, encrpswd, signers, signpswd,
                              aead=None, cipher=None, z=None, armor=False, homedir=None):
    if not homedir:
        homedir = RNPDIR
    params = ['--homedir', homedir, '--sign', '--encrypt', src, '--output', dst]
    pipe = pswd_pipe('\n'.join(encrpswd + signpswd))
    params[2:2] = ['--pass-fd', str(pipe)]

    # Encrypting passwords if any
    if encrpswd:
        params[2:2] = ['--passwords', str(len(encrpswd))]
    # Adding recipients. If list is empty then default will be used.
    for userid in reversed(recipients):
        params[2:2] = ['-r', escape_regex(userid)]
    # Adding signers. If list is empty then default will be used.
    for signer in reversed(signers):
        params[2:2] = ['-u', escape_regex(signer)]
    # Cipher or None for default
    if cipher:
        params[2:2] = ['--cipher', cipher]
    # Armor
    if armor:
        params += ['--armor']
    rnp_params_insert_aead(params, 2, aead)
    rnp_params_insert_z(params, 2, z)

    ret, _, err = run_proc(RNP, params)
    os.close(pipe)
    if ret != 0:
        raise_err('rnp encrypt-and-sign failed', err)


def rnp_decrypt_file(src, dst, password=PASSWORD, homedir=None):
    if not homedir:
        homedir = RNPDIR
    pipe = pswd_pipe(password)
    ret, out, err = run_proc(
        RNP, ['--homedir', homedir, '--pass-fd', str(pipe), '--decrypt', src, '--output', dst])
    os.close(pipe)
    if ret != 0:
        raise_err('rnp decryption failed', out + err)


def rnp_sign_file_ex(src, dst, signers, passwords, options=None, homedir=None):
    if not homedir:
        homedir = RNPDIR
    pipe = pswd_pipe('\n'.join(passwords))
    params = ['--homedir', homedir, '--pass-fd', str(pipe), src]
    if dst:
        params += ['--output', dst]
    if 'cleartext' in options:
        params[4:4] = ['--clearsign']
    else:
        params[4:4] = ['--sign']
        if 'armor' in options:
            params += ['--armor']
        if 'detached' in options:
            params += ['--detach']

    for signer in reversed(signers):
        params[4:4] = ['--userid', escape_regex(signer)]

    ret, _, err = run_proc(RNP, params)
    os.close(pipe)
    if ret != 0:
        raise_err('rnp signing failed', err)


def rnp_sign_file(src, dst, signers, passwords, armor=False, homedir=None):
    options = []
    if armor:
        options += ['armor']
    rnp_sign_file_ex(src, dst, signers, passwords, options, homedir)


def rnp_sign_detached(src, signers, passwords, armor=False):
    options = ['detached']
    if armor:
        options += ['armor']
    rnp_sign_file_ex(src, None, signers, passwords, options)


def rnp_sign_cleartext(src, dst, signers, passwords):
    rnp_sign_file_ex(src, dst, signers, passwords, ['cleartext'])


def rnp_verify_file(src, dst, signer=None, homedir=None):
    if not homedir:
        homedir = RNPDIR
    params = ['--homedir', homedir, '--verify-cat', src, '--output', dst]
    ret, out, err = run_proc(RNP, params)
    if ret != 0:
        raise_err('rnp verification failed', err + out)
    # Check RNP output
    match = re.match(RE_RNP_GOOD_SIGNATURE, err)
    if not match:
        raise_err('wrong rnp verification output', err)
    if signer and (match.group(1).strip() != signer.strip()):
        raise_err('rnp verification failed, wrong signer')


def rnp_verify_detached(sig, signer=None):
    ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--verify', sig])
    if ret != 0:
        raise_err('rnp detached verification failed', err + out)
    # Check RNP output
    match = re.match(RE_RNP_GOOD_SIGNATURE, err)
    if not match:
        raise_err('wrong rnp detached verification output', err)
    if signer and (match.group(1).strip() != signer.strip()):
        raise_err('rnp detached verification failed, wrong signer'.format())


def rnp_verify_cleartext(src, signer=None):
    params = ['--homedir', RNPDIR, '--verify', src]
    ret, out, err = run_proc(RNP, params)
    if ret != 0:
        raise_err('rnp verification failed', err + out)
    # Check RNP output
    match = re.match(RE_RNP_GOOD_SIGNATURE, err)
    if not match:
        raise_err('wrong rnp verification output', err)
    if signer and (match.group(1).strip() != signer.strip()):
        raise_err('rnp verification failed, wrong signer')


def gpg_import_pubring(kpath=None):
    if not kpath:
        kpath = os.path.join(RNPDIR, PUBRING)
    kpath = path_for_gpg(kpath)
    ret, _, err = run_proc(
        GPG, ['--display-charset', CONSOLE_ENCODING, '--batch', '--homedir', GPGHOME, '--import', kpath])
    if ret != 0:
        raise_err(GPG_IMPORT_FAILED, err)


def gpg_import_secring(kpath=None, password=PASSWORD):
    if not kpath:
        kpath = os.path.join(RNPDIR, SECRING)
    kpath = path_for_gpg(kpath)
    ret, _, err = run_proc(
        GPG, ['--display-charset', CONSOLE_ENCODING, '--batch', '--passphrase', password, '--homedir', GPGHOME, '--import', kpath])
    if ret != 0:
        raise_err('gpg secret key import failed', err)


def gpg_export_secret_key(userid, password, keyfile):
    ret, _, err = run_proc(GPG, ['--batch', '--homedir', GPGHOME, GPG_LOOPBACK,
                                 '--yes', '--passphrase', password, '--output',
                                 path_for_gpg(keyfile), '--export-secret-key', userid])

    if ret != 0:
        raise_err('gpg secret key export failed', err)


def gpg_params_insert_z(params, pos, z):
    if z:
        if len(z) > 0 and z[0] is not None:
            params[pos:pos] = ['--compress-algo', z[0]]
        if len(z) > 1 and z[1] is not None:
            params[pos:pos] = ['-z', str(z[1])]


def gpg_encrypt_file(src, dst, cipher=None, z=None, armor=False):
    src = path_for_gpg(src)
    dst = path_for_gpg(dst)
    params = ['--homedir', GPGHOME, '-e', '-r', KEY_ENCRYPT, '--batch',
              '--trust-model', 'always', '--output', dst, src]
    if z:
        gpg_params_insert_z(params, 3, z)
    if cipher:
        params[3:3] = ['--cipher-algo', RNP_TO_GPG_CIPHERS[cipher]]
    if armor:
        params[2:2] = ['--armor']
    if GPG_NO_OLD:
        params[2:2] = ['--allow-old-cipher-algos']

    ret, _, err = run_proc(GPG, params)
    if ret != 0:
        raise_err('gpg encryption failed for cipher ' +
                  (cipher or 'unspecified'), err)


def gpg_symencrypt_file(src, dst, cipher=None, z=None, armor=False, aead=None):
    src = path_for_gpg(src)
    dst = path_for_gpg(dst)
    params = ['--homedir', GPGHOME, '-c', '--s2k-count', '65536', '--batch',
              GPG_LOOPBACK,
              '--passphrase', PASSWORD, '--output', dst, src]
    if z:
        gpg_params_insert_z(params, 3, z)
    if cipher:
        params[3:3] = ['--cipher-algo', RNP_TO_GPG_CIPHERS[cipher]]
    if GPG_NO_OLD:
        params[3:3] = ['--allow-old-cipher-algos']
    if armor:
        params[2:2] = ['--armor']
    if aead is not None:
        if len(aead) > 0 and aead[0] is not None:
            params[3:3] = ['--aead-algo', aead[0]]
        if len(aead) > 1 and aead[1] is not None:
            params[3:3] = ['--chunk-size', str(aead[1] + 6)]
        params[3:3] = ['--rfc4880bis', '--force-aead']

    ret, _, err = run_proc(GPG, params)
    if ret != 0:
        raise_err('gpg symmetric encryption failed for cipher ' + cipher, err)


# gpg-agent occasionally misbehaves under parallel CI load (issue #2457):
# "Corrupted protection" when unwrapping a just-imported protected key, a
# spurious "BAD signature" during verification, "Bad passphrase" or a
# symmetric session-key "Checksum error" - the same agent-state failure with
# different wording across gpg versions. All of them recover on a fresh
# invocation, so retry exactly these signatures and nothing else --
# genuine regressions must still fail.
GPG_TRANSIENT_ERRORS = [
    'Corrupted protection', 'BAD signature', 'Bad passphrase', 'Checksum error']
GPG_TRANSIENT_RETRIES = 3


def run_gpg(params):
    ret, out, err = run_proc(GPG, params)
    for attempt in range(1, GPG_TRANSIENT_RETRIES):
        if ret == 0:
            break
        if not any(e in err for e in GPG_TRANSIENT_ERRORS):
            break
        lastline = err.strip().splitlines()[-1] if err and err.strip() else ''
        print('gpg transient failure (attempt %d/%d), retrying: %s' %
              (attempt, GPG_TRANSIENT_RETRIES, lastline), file=sys.stderr)
        # The misbehaving agent state outlives plain re-invocations (seen as
        # 3 consecutive "BAD signature" retries on CI), so restart the agent
        # between attempts the same way a fresh runner would.
        run_proc(GPGCONF, ['--homedir', GPGHOME, '--kill', 'gpg-agent'])
        time.sleep(1)
        ret, out, err = run_proc(GPG, params)
    return ret, out, err


def skip_special_files(dirpath, names):
    ''' gpg-agent keeps sockets and other special files in its homedir,
        those cannot be copied '''
    skipped = []
    for name in names:
        try:
            mode = os.lstat(os.path.join(dirpath, name)).st_mode
        except OSError:
            skipped += [name]
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
            skipped += [name]
    return skipped


def remove_dir(path):
    ''' Remove a directory, giving gpg-agent time to release its files after
        it was killed. Surfaces the error if the directory is stuck. '''
    for _ in range(50):
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.isdir(path):
            return
        time.sleep(0.1)
    shutil.rmtree(path)

# Tests mutate the keyring directories (key imports and deletions, generated
# keys), and gpg-agent keeps the imported secret keys cached between
# invocations. A whole-test retry must therefore start from the keyrings the
# failed attempt started from: re-running against the leftovers of the failed
# attempt turns a recoverable gpg failure into a hard one, since the re-run
# reaches un-retried gpg calls with a keyring a fresh runner would never have
# (issue #2672).


def keyring_dirs():
    return (RNPDIR, RNPDIR2, GPGDIR)


def save_keyrings():
    ''' Copy the keyring directories, so a retry can be run on the same state
        the failed attempt was started from '''
    snapshot = tempfile.mkdtemp(prefix='rnpkeyrings')
    for path in keyring_dirs():
        if os.path.isdir(path):
            shutil.copytree(path, os.path.join(snapshot, os.path.basename(path)),
                            symlinks=True, ignore=skip_special_files)
    return snapshot


def restore_keyrings(snapshot):
    ''' Put the keyrings back and restart gpg-agent, so the re-run sees what a
        fresh runner would see '''
    run_proc(GPGCONF, ['--homedir', GPGHOME, '--kill', 'gpg-agent'])
    for path in keyring_dirs():
        saved = os.path.join(snapshot, os.path.basename(path))
        remove_dir(path)
        if os.path.isdir(saved):
            shutil.copytree(saved, path, symlinks=True)


def retry_transient(func):
    # Retrying the gpg invocation alone cannot recover when gpg produced or
    # verified a broken artifact (the retry re-verifies the same file and
    # fails identically -- observed as "BAD signature" surviving both plain
    # and agent-restart retries on CI). Re-running the whole test with fresh
    # workfiles and the keyrings restored is the smallest retry unit that
    # recovers, mirroring a rerun on a fresh runner. Genuine regressions fail
    # every attempt, so they still fail the test.
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        keyrings = save_keyrings()
        try:
            for attempt in range(1, GPG_TRANSIENT_RETRIES + 1):
                try:
                    return func(*args, **kwargs)
                except CLIError as err:
                    log = getattr(err, 'log', '') or ''
                    if attempt == GPG_TRANSIENT_RETRIES:
                        raise
                    if not any(sig in log for sig in GPG_TRANSIENT_ERRORS):
                        raise
                    print('gpg transient failure, re-running test (attempt %d/%d): %s' %
                          (attempt + 1, GPG_TRANSIENT_RETRIES, err.message), file=sys.stderr)
                    restore_keyrings(keyrings)
                    clear_workfiles()
                    time.sleep(1)
            raise AssertionError('unreachable: the last attempt always re-raises')
        finally:
            remove_dir(keyrings)
    return wrapper


def check_entity_result(ok, expected, entity, what):
    ''' Check the boolean result of a Rnp/GnuPG wrapper call. On mismatch
        raise CLIError carrying the captured output, so that retry_transient()
        can recognize the transient gpg-agent failures (issues #2457, #2859)
        instead of seeing a bare assertion error. '''
    if ok == expected:
        return
    if expected:
        raise_err('%s failed' % what, getattr(entity, 'log', ''))
    raise_err('%s unexpectedly succeeded' % what, getattr(entity, 'log', ''))


def rerun_transient_gpg_tests():
    for name, obj in list(globals().items()):
        if not isinstance(obj, type) or not issubclass(obj, unittest.TestCase):
            continue
        if obj.__module__ != __name__:
            continue
        for method in [m for m in vars(obj) if m.startswith('test_')]:
            setattr(obj, method, retry_transient(vars(obj)[method]))


def gpg_decrypt_file(src, dst, keypass):
    src = path_for_gpg(src)
    dst = path_for_gpg(dst)
    ret, _, err = run_gpg(['--display-charset', CONSOLE_ENCODING, '--homedir', GPGHOME, GPG_LOOPBACK, '--batch',
                           '--yes', '--passphrase', keypass, '--trust-model',
                           'always', '-o', dst, '-d', src])
    if ret != 0:
        raise_err('gpg decryption failed', err)


def gpg_verify_file(src, dst, signer=None):
    src = path_for_gpg(src)
    dst = path_for_gpg(dst)
    ret, _, err = run_gpg(['--display-charset', CONSOLE_ENCODING, '--homedir', GPGHOME, '--batch',
                           '--yes', '--trust-model', 'always', '-o', dst, '--verify', src])
    if ret != 0:
        raise_err('gpg verification failed', err)
    # Check GPG output
    match = re.match(RE_GPG_GOOD_SIGNATURE, err)
    if not match:
        raise_err('wrong gpg verification output', err)
    if signer and (match.group(1) != signer):
        raise_err('gpg verification failed, wrong signer')


def gpg_verify_detached(src, sig, signer=None):
    src = path_for_gpg(src)
    sig = path_for_gpg(sig)
    ret, _, err = run_gpg(['--display-charset', CONSOLE_ENCODING, '--homedir', GPGHOME, '--batch', '--yes', '--trust-model',
                           'always', '--verify', sig, src])
    if ret != 0:
        raise_err('gpg detached verification failed', err)
    # Check GPG output
    match = re.match(RE_GPG_GOOD_SIGNATURE, err)
    if not match:
        raise_err('wrong gpg detached verification output', err)
    if signer and (match.group(1) != signer):
        raise_err('gpg detached verification failed, wrong signer')


def gpg_verify_cleartext(src, signer=None):
    src = path_for_gpg(src)
    ret, _, err = run_gpg(
        ['--display-charset', CONSOLE_ENCODING, '--homedir', GPGHOME, '--batch', '--yes', '--trust-model', 'always', '--verify', src])
    if ret != 0:
        raise_err('gpg cleartext verification failed', err)
    # Check GPG output
    match = re.match(RE_GPG_GOOD_SIGNATURE, err)
    if not match:
        raise_err('wrong gpg verification output', err)
    if signer and (match.group(1) != signer):
        raise_err('gpg verification failed, wrong signer')


def gpg_sign_file(src, dst, signer, z=None, armor=False):
    src = path_for_gpg(src)
    dst = path_for_gpg(dst)
    params = ['--homedir', GPGHOME, GPG_LOOPBACK, '--batch', '--yes',
              '--passphrase', PASSWORD, '--trust-model', 'always', '-u', signer, '-o',
              dst, '-s', src]
    if z:
        gpg_params_insert_z(params, 3, z)
    if armor:
        params.insert(2, '--armor')
    ret, _, err = run_proc(GPG, params)
    if ret != 0:
        raise_err('gpg signing failed', err)


def gpg_sign_detached(src, signer, armor=False, textsig=False):
    src = path_for_gpg(src)
    params = ['--homedir', GPGHOME, GPG_LOOPBACK, '--batch', '--yes',
              '--passphrase', PASSWORD, '--trust-model', 'always', '-u', signer,
              '--detach-sign', src]
    if armor:
        params.insert(2, '--armor')
    if textsig:
        params.insert(2, '--text')
    ret, _, err = run_proc(GPG, params)
    if ret != 0:
        raise_err('gpg detached signing failed', err)


def gpg_sign_cleartext(src, dst, signer):
    src = path_for_gpg(src)
    dst = path_for_gpg(dst)
    params = ['--homedir', GPGHOME, GPG_LOOPBACK, '--batch', '--yes', '--passphrase',
              PASSWORD, '--trust-model', 'always', '-u', signer, '-o', dst, '--clearsign', src]
    ret, _, err = run_proc(GPG, params)
    if ret != 0:
        raise_err('gpg cleartext signing failed', err)


def gpg_agent_clear_cache():
    run_proc(GPGCONF, ['--homedir', GPGHOME, '--kill', 'gpg-agent'])


'''
    Things to try here later on:
    - different symmetric algorithms
    - different file sizes (block len/packet len tests)
    - different public key algorithms
    - different compression levels/algorithms
'''


def gpg_to_rnp_encryption(filesize, cipher=None, z=None):
    '''
    Encrypts with GPG and decrypts with RNP
    '''
    src, dst, dec = reg_workfiles('cleartext', '.txt', '.gpg', '.rnp')
    # Generate random file of required size
    random_text(src, filesize)
    for armor in [False, True]:
        # Encrypt cleartext file with GPG
        gpg_encrypt_file(src, dst, cipher, z, armor)
        # Decrypt encrypted file with RNP
        rnp_decrypt_file(dst, dec)
        compare_files(src, dec, RNP_DATA_DIFFERS)
        remove_files(dst, dec)
    clear_workfiles()


def file_encryption_rnp_to_gpg(filesize, z=None):
    '''
    Encrypts with RNP and decrypts with GPG and RNP
    '''
    # TODO: Would be better to do "with reg_workfiles() as src,dst,enc ... and
    # do cleanup at the end"
    src, dst, enc = reg_workfiles('cleartext', '.txt', '.gpg', '.rnp')
    # Generate random file of required size
    random_text(src, filesize)
    for armor in [False, True]:
        # Encrypt cleartext file with RNP
        rnp_encrypt_file_ex(src, enc, [KEY_ENCRYPT], None, None, None, z, armor)
        # Decrypt encrypted file with GPG
        gpg_decrypt_file(enc, dst, PASSWORD)
        compare_files(src, dst, GPG_DATA_DIFFERS)
        remove_files(dst)
        # Decrypt encrypted file with RNP
        rnp_decrypt_file(enc, dst)
        compare_files(src, dst, RNP_DATA_DIFFERS)
        remove_files(enc, dst)
    clear_workfiles()


'''
    Things to try later:
    - different public key algorithms
    - decryption with generated by GPG and imported keys
'''


def rnp_sym_encryption_gpg_to_rnp(filesize, cipher=None, z=None):
    src, dst, dec = reg_workfiles('cleartext', '.txt', '.gpg', '.rnp')
    # Generate random file of required size
    random_text(src, filesize)
    for armor in [False, True]:
        # Encrypt cleartext file with GPG
        gpg_symencrypt_file(src, dst, cipher, z, armor)
        # Decrypt encrypted file with RNP
        rnp_decrypt_file(dst, dec)
        compare_files(src, dec, RNP_DATA_DIFFERS)
        remove_files(dst, dec)
    clear_workfiles()


def rnp_sym_encryption_rnp_to_gpg(filesize, cipher=None, z=None, s2k_iter=False, s2k_msec=False):
    src, dst, enc = reg_workfiles('cleartext', '.txt', '.gpg', '.rnp')
    # Generate random file of required size
    random_text(src, filesize)
    for armor in [False, True]:
        # Encrypt cleartext file with RNP
        rnp_encrypt_file_ex(src, enc, None, [PASSWORD], None, cipher, z, armor, s2k_iter, s2k_msec)
        # Decrypt encrypted file with GPG
        gpg_decrypt_file(enc, dst, PASSWORD)
        compare_files(src, dst, GPG_DATA_DIFFERS)
        remove_files(dst)
        # Decrypt encrypted file with RNP
        rnp_decrypt_file(enc, dst)
        compare_files(src, dst, RNP_DATA_DIFFERS)
        remove_files(enc, dst)
    clear_workfiles()


def pattern_text(path, size):
    # Write a deterministic repeating pattern, so a test hits the same data on
    # every run, unlike random_text()
    pattern = '0123456789abcdefghijklmnopqrstuvwxyz'
    with open(path, 'w+') as f:
        f.write((pattern * (size // len(pattern) + 1))[:size])


def rnp_sym_encryption_rnp_aead(filesize, cipher=None, z=None, aead=None, usegpg=False):
    src, dst, enc = reg_workfiles('cleartext', '.txt', '.rnp', '.enc')
    # Generate random file of required size
    random_text(src, filesize)
    # Encrypt cleartext file with RNP
    rnp_encrypt_file_ex(src, enc, None, [PASSWORD], aead, cipher, z)
    # Decrypt encrypted file with RNP
    rnp_decrypt_file(enc, dst)
    compare_files(src, dst, RNP_DATA_DIFFERS)
    remove_files(dst)

    if usegpg:
        # Decrypt encrypted file with GPG
        gpg_decrypt_file(enc, dst, PASSWORD)
        compare_files(src, dst, GPG_DATA_DIFFERS)
        remove_files(dst, enc)
        # Encrypt cleartext file with GPG
        gpg_symencrypt_file(src, enc, cipher, z, False, aead)
        # Decrypt encrypted file with RNP
        rnp_decrypt_file(enc, dst)
        compare_files(src, dst, RNP_DATA_DIFFERS)

    clear_workfiles()


def rnp_signing_rnp_to_gpg(filesize):
    src, sig, ver = reg_workfiles('cleartext', '.txt', '.sig', '.ver')
    # Generate random file of required size
    random_text(src, filesize)
    for armor in [False, True]:
        # Sign file with RNP
        rnp_sign_file(src, sig, [KEY_SIGN_RNP], [PASSWORD], armor)
        # Verify signed file with RNP
        rnp_verify_file(sig, ver, KEY_SIGN_RNP)
        compare_files(src, ver, 'rnp verified data differs')
        remove_files(ver)
        # Verify signed message with GPG
        gpg_verify_file(sig, ver, KEY_SIGN_RNP)
        compare_files(src, ver, 'gpg verified data differs')
        remove_files(sig, ver)
    clear_workfiles()


def rnp_detached_signing_rnp_to_gpg(filesize):
    src, sig, asc = reg_workfiles('cleartext', '.txt', EXT_SIG, EXT_ASC)
    # Generate random file of required size
    random_text(src, filesize)
    for armor in [True, False]:
        # Sign file with RNP
        rnp_sign_detached(src, [KEY_SIGN_RNP], [PASSWORD], armor)
        sigpath = asc if armor else sig
        # Verify signature with RNP
        rnp_verify_detached(sigpath, KEY_SIGN_RNP)
        # Verify signed message with GPG
        gpg_verify_detached(src, sigpath, KEY_SIGN_RNP)
        remove_files(sigpath)
    clear_workfiles()


def rnp_cleartext_signing_rnp_to_gpg(filesize):
    src, asc = reg_workfiles('cleartext', '.txt', EXT_ASC)
    # Generate random text with only LF/CRLF line endings: GnuPG collapses
    # repeated CRs in cleartext signatures while RNP preserves them.
    random_text_canonical(src, filesize)
    # Sign file with RNP
    rnp_sign_cleartext(src, asc, [KEY_SIGN_RNP], [PASSWORD])
    # Verify signature with RNP
    rnp_verify_cleartext(asc, KEY_SIGN_RNP)
    # Verify signed message with GPG
    gpg_verify_cleartext(asc, KEY_SIGN_RNP)
    clear_workfiles()


def rnp_signing_gpg_to_rnp(filesize, z=None):
    src, sig, ver = reg_workfiles('cleartext', '.txt', '.sig', '.ver')
    # Generate random file of required size
    random_text(src, filesize)
    for armor in [True, False]:
        # Sign file with GPG
        gpg_sign_file(src, sig, KEY_SIGN_GPG, z, armor)
        # Verify file with RNP
        rnp_verify_file(sig, ver, KEY_SIGN_GPG)
        compare_files(src, ver, 'rnp verified data differs')
        remove_files(sig, ver)
    clear_workfiles()


def rnp_detached_signing_gpg_to_rnp(filesize, textsig=False):
    src, sig, asc = reg_workfiles('cleartext', '.txt', EXT_SIG, EXT_ASC)
    # Generate random file of required size
    if textsig:
        # GnuPG collapses repeated CRs in text mode while RNP preserves them;
        # keep the interop input free of extra CRs.
        random_text_canonical(src, filesize)
    else:
        random_text(src, filesize)
    for armor in [True, False]:
        # Sign file with GPG
        gpg_sign_detached(src, KEY_SIGN_GPG, armor, textsig)
        sigpath = asc if armor else sig
        # Verify file with RNP
        rnp_verify_detached(sigpath, KEY_SIGN_GPG)
    clear_workfiles()


def rnp_cleartext_signing_gpg_to_rnp(filesize):
    src, asc = reg_workfiles('cleartext', '.txt', EXT_ASC)
    # GnuPG collapses repeated CRs in cleartext signatures while RNP preserves
    # them; keep the interop input free of extra CRs.
    random_text_canonical(src, filesize)
    # Sign file with GPG
    gpg_sign_cleartext(src, asc, KEY_SIGN_GPG)
    # Verify signature with RNP
    rnp_verify_cleartext(asc, KEY_SIGN_GPG)
    # Verify signed message with GPG
    gpg_verify_cleartext(asc, KEY_SIGN_GPG)
    clear_workfiles()


def gpg_check_features():
    global GPG_ELG, GPG_AEAD, GPG_AEAD_EAX, GPG_AEAD_OCB, GPG_NO_OLD, GPG_BRAINPOOL
    global GPG_3DES, GPG_IDEA, GPG_CAST5, GPG_BROKEN_ECDH_IMPORT
    _, out, _ = run_proc(GPG, ["--version"])
    # El Gamal
    GPG_ELG = re.match(r'(?s)^.*ELG.*', out) is not None
    # old symmetric ciphers
    GPG_3DES = re.match(r'(?s)^.*3DES.*', out) is not None
    GPG_IDEA = re.match(r'(?s)^.*IDEA.*', out) is not None
    GPG_CAST5 = re.match(r'(?s)^.*CAST5.*', out) is not None
    # AEAD
    GPG_AEAD_EAX = re.match(r'(?s)^.*AEAD:.*EAX.*', out) is not None
    GPG_AEAD_OCB = re.match(r'(?s)^.*AEAD:.*OCB.*', out) is not None
    # Version 2.3.0-beta1598 and up drops support of 64-bit block algos
    match = re.match(r'(?s)^.*gpg \(GnuPG[^\)]*\) (\d+)\.(\d+)\.(\d+)(-beta(\d+))?.*$', out)
    if not match:
        raise_err('Failed to parse GnuPG version.')
    ver = [int(match.group(1)), int(match.group(2)), int(match.group(3))]
    beta = int(match.group(5)) if match.group(5) else 0
    if not beta:
        GPG_NO_OLD = ver >= [2, 3, 0]
    else:
        GPG_NO_OLD = ver == [2, 3, 0] and (beta >= 1598)
    # Version 2.4.0 and up doesn't support EAX and doesn't has AEAD in output
    if ver >= [2, 4, 0]:
        GPG_AEAD_OCB = True
        GPG_AEAD_EAX = False
    # GnuPG 2.5.24 imports unprotected ECDH secret keys with a broken keygrip (T8469)
    GPG_BROKEN_ECDH_IMPORT = ver == [2, 5, 24]
    GPG_AEAD = GPG_AEAD_OCB or GPG_AEAD_EAX
    # Check whether Brainpool curves are supported
    _, out, _ = run_proc(GPG, ["--with-colons", "--list-config", "curve"])
    GPG_BRAINPOOL = re.match(r'(?s)^.*brainpoolP256r1.*', out) is not None
    print('GPG_ELG: ' + str(GPG_ELG))
    print('GPG_AEAD_EAX: ' + str(GPG_AEAD_EAX))
    print('GPG_AEAD_OCB: ' + str(GPG_AEAD_OCB))
    print('GPG_NO_OLD: ' + str(GPG_NO_OLD))
    print('GPG_BROKEN_ECDH_IMPORT: ' + str(GPG_BROKEN_ECDH_IMPORT))
    print('GPG_BRAINPOOL: ' + str(GPG_BRAINPOOL))


def rnp_check_features():
    global RNP_TWOFISH, RNP_BRAINPOOL, RNP_AEAD, RNP_AEAD_EAX, RNP_AEAD_OCB
    global RNP_AEAD_GCM, RNP_IDEA, RNP_BLOWFISH, RNP_CAST5, RNP_RIPEMD160
    global RNP_SHA3, RNP_PQC, RNP_SM2, RNP_SM4, RNP_CRYPTO_REFRESH
    global RNP_BZIP2, RNP_PERSISTENT_SYMMETRIC_KEYS
    global RNP_BOTAN_OCB_AV
    global RNP_BACKEND
    ret, out, _ = run_proc(RNP, ['--version'])
    if ret != 0:
        raise_err('Failed to get RNP version.')
    # AEAD
    RNP_AEAD_EAX = re.match(r'(?s)^.*AEAD:.*EAX.*', out) is not None
    RNP_AEAD_OCB = re.match(r'(?s)^.*AEAD:.*OCB.*', out) is not None
    RNP_AEAD_GCM = re.match(r'(?s)^.*AEAD:.*GCM.*', out) is not None
    RNP_AEAD = RNP_AEAD_EAX or RNP_AEAD_OCB or RNP_AEAD_GCM
    # The openssl crypto backend reports itself as OpenSSL or LibreSSL
    openssl_backend = re.match(r'(?s)^.*Backend.*(OpenSSL|LibreSSL).*', out) is not None
    # OpenSSL backend
    if openssl_backend:
        RNP_BACKEND = 'openssl'
    # Botan OCB crash
    if re.match(r'(?s)^.*Backend.*Botan.*', out):
        RNP_BACKEND = 'botan'
        match = re.match(r'(?s)^.*Backend version: ([\d]+)\.([\d]+)\.([\d]+).*$', out)
        ver = [int(match.group(1)), int(match.group(2)), int(match.group(3))]
        if ver <= [2, 19, 3]:
            RNP_BOTAN_OCB_AV = True
        if (ver >= [3, 0, 0]) and (ver <= [3, 2, 0]):
            RNP_BOTAN_OCB_AV = True
    if not RNP_BACKEND:
        raise_err('Failed to detect backend!')
    # Twofish
    RNP_TWOFISH = re.match(r'(?s)^.*Encryption:.*TWOFISH.*', out) is not None
    # Brainpool curves
    RNP_BRAINPOOL = re.match(r'(?s)^.*Curves:.*brainpoolP256r1.*brainpoolP384r1.*brainpoolP512r1.*', out) is not None
    # IDEA encryption algorithm
    RNP_IDEA = re.match(r'(?s)^.*Encryption:.*IDEA.*', out) is not None
    RNP_BLOWFISH = re.match(r'(?s)^.*Encryption:.*BLOWFISH.*', out) is not None
    RNP_CAST5 = re.match(r'(?s)^.*Encryption:.*CAST5.*', out) is not None
    RNP_RIPEMD160 = re.match(r'(?s)^.*Hash:.*RIPEMD160.*', out) is not None
    RNP_SHA3 = re.match(r'(?s)^.*Hash:.*SHA3-256.*SHA3-512.*', out) is not None
    # BZip2 compression
    RNP_BZIP2 = re.match(r'(?s)^.*Compression:.*BZip2.*', out) is not None
    # SM2
    RNP_SM2 = re.match(r'(?s)^.*Public key:.*SM2.*', out) is not None
    # SM4, the symmetric cipher of the SM2 suite
    RNP_SM4 = re.match(r'(?s)^.*Encryption:.*SM4.*', out) is not None
    # Determine PQC support.
    pqc_strs = ['ML-KEM', 'ML-DSA']
    RNP_PQC = any([re.match('(?s)^.*Public key:.*' + scheme + '.*', out) is not None for scheme in pqc_strs])
    crypto_refresh_strs = ['ED25519', 'ED448', 'X448']
    RNP_CRYPTO_REFRESH = any([re.match('(?s)^.*Public key:.*' + scheme + '.*', out) is not None for scheme in crypto_refresh_strs])
    RNP_PERSISTENT_SYMMETRIC_KEYS = re.match(r'(?s)^.*Public key:.*Persistent Symmetric.*', out) is not None
    print('RNP_TWOFISH: ' + str(RNP_TWOFISH))
    print('RNP_BLOWFISH: ' + str(RNP_BLOWFISH))
    print('RNP_IDEA: ' + str(RNP_IDEA))
    print('RNP_CAST5: ' + str(RNP_CAST5))
    print('RNP_RIPEMD160: ' + str(RNP_RIPEMD160))
    print('RNP_SHA3: ' + str(RNP_SHA3))
    print('RNP_BZIP2: ' + str(RNP_BZIP2))
    print('RNP_BRAINPOOL: ' + str(RNP_BRAINPOOL))
    print('RNP_AEAD_EAX: ' + str(RNP_AEAD_EAX))
    print('RNP_AEAD_OCB: ' + str(RNP_AEAD_OCB))
    print('RNP_AEAD_GCM: ' + str(RNP_AEAD_GCM))
    print('RNP_BOTAN_OCB_AV: ' + str(RNP_BOTAN_OCB_AV))
    print('RNP_SM4: ' + str(RNP_SM4))
    print('RNP_PQC: ' + str(RNP_PQC))


def setup(loglvl):
    # Setting up directories.
    global RMWORKDIR, WORKDIR, RNPDIR, RNPDIR2, RNP, RNPK, RNPSOP, GPG, GPGDIR, GPGHOME, GPGCONF
    logging.basicConfig(stream=sys.stderr, format="%(message)s")
    logging.getLogger().setLevel(loglvl)
    WORKDIR = tempfile.mkdtemp(prefix='rnpctmp')
    set_workdir(WORKDIR)
    RMWORKDIR = True

    logging.info('Running in ' + WORKDIR)

    RNPDIR = os.path.join(WORKDIR, '.rnp')
    RNPDIR2 = RNPDIR + '2'
    RNP = os.getenv('RNP_TESTS_RNP_PATH') or 'rnp'
    RNPK = os.getenv('RNP_TESTS_RNPKEYS_PATH') or 'rnpkeys'
    RNPSOP = os.getenv('RNP_TESTS_RNPSOP_PATH') or 'rnpsop'
    shutil.rmtree(RNPDIR, ignore_errors=True)
    os.mkdir(RNPDIR, 0o700)

    os.environ["RNP_LOG_CONSOLE"] = "1"

    GPGDIR = os.path.join(WORKDIR, '.gpg')
    GPG = os.getenv('RNP_TESTS_GPG_PATH') or find_utility('gpg')
    GPGCONF = os.getenv('RNP_TESTS_GPGCONF_PATH') or find_utility('gpgconf')
    if is_windows():
        detect_gpg_path_style()
    GPGHOME = path_for_gpg(GPGDIR) if is_windows() else GPGDIR
    gpg_check_features()
    rnp_check_features()
    shutil.rmtree(GPGDIR, ignore_errors=True)
    os.mkdir(GPGDIR, 0o700)


def detect_gpg_path_style():
    ''' Detect whether the gpg executable on Windows expects native Windows
        paths or MSYS-style (/c/...) paths (#2150). '''
    if sys.platform.startswith('msys'):
        set_gpg_path_style('msys')
        return
    probehome = os.path.join(WORKDIR, '.gpgprobe')
    os.mkdir(probehome, 0o700)
    try:
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', probehome,
                                   '--list-packets', data_path(PUBRING_1)])
    finally:
        shutil.rmtree(probehome, ignore_errors=True)
    set_gpg_path_style('native' if ret == 0 else 'msys')


def data_path(subpath):
    ''' Constructs a native path to the tests data file/dir (#1893, #2150).
        The subpath is relative to the data directory and is written with '/'
        separators; RNP_TEST_DATA points at the copied data directory when
        the suite runs under CTest.'''
    base = os.getenv('RNP_TEST_DATA')
    if not base:
        base = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data')
    return os.path.normpath(os.path.join(base, *subpath.split('/')))


def path_regex(path):
    ''' Returns a regular expression matching path with either path
        separator, for comparisons against tool output (#2150). '''
    parts = re.split(r'[\\/]+', os.path.normpath(path))
    return r'[\\/]'.join(re.escape(part) for part in parts)


def key_path(file_base_name, secret):
    ''' Constructs path to the .gpg file'''
    path = os.path.join(data_path('cli_EncryptSign'), file_base_name)
    return ''.join([path, '-sec' if secret else '', '.gpg'])


def rnp_supported_ciphers(aead=False):
    ciphers = ['AES', 'AES192', 'AES256']
    # AEAD on the OpenSSL backend supports AES only
    if aead and RNP_BACKEND == 'openssl':
        return ciphers
    ciphers += ['CAMELLIA128', 'CAMELLIA192', 'CAMELLIA256']
    if RNP_TWOFISH:
        ciphers += ['TWOFISH']
    # AEAD supports only 128-bit block ciphers
    if aead:
        return ciphers
    ciphers += ['3DES']
    if RNP_IDEA:
        ciphers += ['IDEA']
    if RNP_BLOWFISH:
        ciphers += ['BLOWFISH']
    if RNP_CAST5:
        ciphers += ['CAST5']
    return ciphers


class TestIdMixin(object):

    @property
    def test_id(self):
        return "".join(self.id().split('.')[1:3])


class KeyLocationChooserMixin(object):
    def __init__(self):
        # If set it will try to import a key from provided location
        # otherwise it will try to generate a key
        self.__op_key_location = None
        self.__op_key_gen_cmd = None

    @property
    def operation_key_location(self):
        return self.__op_key_location

    @operation_key_location.setter
    def operation_key_location(self, key):
        if (type(key) is not tuple):
            raise RuntimeError("Key must be tuple(pub,sec)")
        self.__op_key_location = key
        self.__op_key_gen_cmd = None

    @property
    def operation_key_gencmd(self):
        return self.__op_key_gen_cmd

    @operation_key_gencmd.setter
    def operation_key_gencmd(self, cmd):
        self.__op_key_gen_cmd = cmd
        self.__op_key_location = None


'''
    Things to try here later on:
    - different public key algorithms
    - different key protection levels/algorithms
    - armored import/export
'''


class Keystore(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        clear_keyrings()

    @classmethod
    def tearDownClass(cls):
        clear_keyrings()

    def tearDown(self):
        clear_workfiles()

    def test_generate_key_subkey_bits(self):
        userid = 'subkeybits@rnptest'
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD, '--notty',
                                      '--userid', userid, '--numbits', '2048', '--sub-numbits', '3072',
                                      '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED + ': ' + err)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys', userid])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, r'(?s)pub\s+RSA 2048.*sub\s+RSA 3072')

    def _rnpkey_generate_rsa(self, bits=None):
        # Setup command line params
        if bits:
            params = ['--numbits', str(bits)]
        else:
            params = []
            bits = 3072

        userid = str(bits) + '@rnptest'
        # Open pipe for password
        pipe = pswd_pipe(PASSWORD)
        params = params + ['--homedir', RNPDIR, '--pass-fd', str(pipe),
                           '--userid', userid, '--s2k-iterations', '50000', '--generate-key']
        # Run key generation
        ret, _, _ = run_proc(RNPK, params)
        os.close(pipe)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Check packets using the gpg
        match = check_packets(os.path.join(RNPDIR, PUBRING), RE_RSA_KEY)
        self.assertTrue(match, 'generated key check failed')
        keybits = int(match.group(1))
        self.assertLessEqual(keybits, bits, 'too much bits')
        self.assertGreater(keybits, bits - 8, 'too few bits')
        keyid = match.group(2)
        self.assertEqual(match.group(3), userid, 'wrong user id')
        # List keys using the rnpkeys
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        match = re.match(RE_RSA_KEY_LIST, out)
        # Compare key ids
        self.assertTrue(match, 'wrong RSA key list output')
        primary_fp = match.group(2).replace(' ', '')
        self.assertEqual(primary_fp[-16:], keyid.lower(), 'wrong fp')
        self.assertEqual(match.group(1), str(bits), 'wrong key bits in list')
        # Import key to the gnupg
        ret, _, _ = run_proc(GPG, ['--batch', '--passphrase', PASSWORD,
                                   GPG_LOOPBACK,
                                   '--homedir',
                                   GPGHOME, '--import',
                                   path_for_gpg(os.path.join(RNPDIR, PUBRING)),
                                   path_for_gpg(os.path.join(RNPDIR, SECRING))])
        self.assertEqual(ret, 0, GPG_IMPORT_FAILED)
        # Cleanup and return
        clear_keyrings()

    def test_generate_default_rsa_key(self):
        self._rnpkey_generate_rsa()

    def test_generate_empty_keyring_no_notice(self):
        '''
        Key generation into an empty home directory must not print the
        notice about the empty keyring.
        '''
        emptydir = os.path.join(RNPDIR, 'empty')
        shutil.rmtree(emptydir, ignore_errors=True)
        os.mkdir(emptydir, 0o700)
        params = ['--homedir', emptydir, '--password', 'password', '--userid',
                  'empty_keyring@rnp', '--generate-key']
        ret, out, err = run_proc(RNPK, params)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        self.assertNotRegex(err, r'(?s)^.*Keyring directory.*is empty.*')
        self.assertNotRegex(out, r'(?s)^.*Keyring directory.*is empty.*')
        # The notice is still displayed for the commands which need the keys.
        emptydir2 = os.path.join(RNPDIR, 'empty2')
        shutil.rmtree(emptydir2, ignore_errors=True)
        os.mkdir(emptydir2, 0o700)
        ret, _, err = run_proc(RNPK, ['--homedir', emptydir2, '--list-keys'])
        self.assertRegex(err, r'(?s)^.*Keyring directory.*is empty.*')

    def test_generate_primary_only_persisted(self):
        '''
        Key generation with --alg and without --sub-alg must generate and
        persist the primary key only, see issue #2650: the key used to be
        printed and then silently discarded.
        '''
        clear_keyrings()
        params = ['--homedir', RNPDIR, '--password=', '--userid', 'primary_only@rnp',
                  '--alg', 'RSA', '--generate-key']
        ret, out, _ = run_proc(RNPK, params)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        self.assertRegex(out, r'(?s)^.*RSA.*primary_only@rnp.*')
        # The key must be persisted: list-keys reads the keyrings from disk
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, r'(?s)^.*pub.*RSA.*primary_only@rnp.*')
        self.assertNotRegex(out, r'(?s)^.*ssb.*')

    def test_generate_sign_only_expert(self):
        '''
        Expert mode can generate a signing-only key: option 18 is ECDSA
        without an encryption subkey, option 20 is EdDSA without a subkey.
        '''
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--notty',
                                      '--userid', 'sign_only_ecdsa@rnp',
                                      '--generate-key', '--expert'], '18\n1\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, r'(?s)^.*pub.*ECDSA.*sign_only_ecdsa@rnp.*')
        self.assertNotRegex(out, r'(?s)^.*ssb.*')
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--notty',
                                      '--userid', 'sign_only_eddsa@rnp',
                                      '--generate-key', '--expert'], '20\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, r'(?s)^.*pub.*EdDSA.*sign_only_eddsa@rnp.*')
        self.assertNotRegex(out, r'(?s)^.*ssb.*')

    def test_generate_persistent_symmetric_key(self):
        '''
        rnpkeys --alg "Persistent Symmetric" generates a standalone v6
        persistent symmetric key; --numbits selects 128/192/256 and defaults
        to 256, while other bit sizes are rejected.
        '''
        if not (RNP_CRYPTO_REFRESH and RNP_PERSISTENT_SYMMETRIC_KEYS):
            self.skipTest('No persistent symmetric keys support')
        clear_keyrings()
        params = ['--homedir', RNPDIR, '--notty', '--password=', '--alg',
                  'Persistent Symmetric', '--generate-key']
        ret, out, err = run_proc(RNPK, params)
        self.assertEqual(ret, 0, KEY_GEN_FAILED + ': ' + err)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys', '--secret'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED + ': ' + err)
        self.assertRegex(out, r'(?s)^.*sec\s+Persistent Symmetric 256.*')
        self.assertNotRegex(out, r'(?s).*\bpub\s+\d+/')

        clear_keyrings()
        params = ['--homedir', RNPDIR, '--notty', '--password=', '--alg',
                  'Persistent Symmetric', '--numbits', '128', '--generate-key']
        ret, _, err = run_proc(RNPK, params)
        self.assertEqual(ret, 0, KEY_GEN_FAILED + ': ' + err)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys', '--secret'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED + ': ' + err)
        self.assertRegex(out, r'(?s)^.*sec\s+Persistent Symmetric 128.*')

        clear_keyrings()
        params = ['--homedir', RNPDIR, '--notty', '--password=', '--alg',
                  'Persistent Symmetric', '--numbits', '1024', '--generate-key']
        ret, _, err = run_proc(RNPK, params)
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong bits value: 1024.*')

    def test_ed448_x448_key_usage(self):
        '''
        Generate an Ed448 primary key with an X448 encryption subkey, reload
        the keyrings, then sign/verify with the Ed448 key and encrypt/decrypt
        with the X448 subkey. Regression test for issues #2648 and #2649:
        the Ed448 self-signatures must parse on reload and the encryption to
        an X448 recipient must not crash.
        '''
        if not RNP_CRYPTO_REFRESH:
            self.skipTest('No crypto-refresh support')
        clear_keyrings()
        params = ['--homedir', RNPDIR, '--password=', '--userid', 'ed448_x448@rnp',
                  '--alg', 'ED448', '--sub-alg', 'X448', '--generate-key']
        ret, _, _ = run_proc(RNPK, params)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Reloading the keyrings must parse the Ed448 self-signatures
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, r'(?s)^.*ED448.*ed448_x448@rnp.*')
        self.assertRegex(out, r'(?s)^.*X448.*')
        # Sign and verify with the Ed448 primary key
        src, sig, enc, dec = reg_workfiles('ed448x448', '.txt', '.sig', '.pgp', '.dec')
        random_text(src, 100)
        # RFC 9580 12.7: Ed448 signatures use SHA-512
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--sign', '--detach',
                                     '--userid', 'ed448_x448@rnp', '--output', sig, src])
        self.assertEqual(ret, 0, 'failed to sign with Ed448: ' + err)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--verify', '--source', src, sig])
        self.assertEqual(ret, 0, 'failed to verify Ed448 signature: ' + err)
        # Encrypt to the X448 subkey and decrypt
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--encrypt', '--recipient',
                                     'ed448_x448@rnp', '--output', enc, src])
        self.assertEqual(ret, 0, 'failed to encrypt to X448: ' + err)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--decrypt', '--output', dec, enc])
        self.assertEqual(ret, 0, 'failed to decrypt X448 message: ' + err)
        compare_files(src, dec, 'decrypted data mismatch')

    def test_rnpkeys_migrate_pqc(self):
        '''
        rnpkeys --migrate-pqc: dry run leaves the keyrings unchanged, a version 4
        key gets a cross-certified version 6 successor, the successor signs,
        encrypts and decrypts, a second run is a no-op, and public-only and
        revoked keys are reported and skipped.
        '''
        if not (RNP_PQC and RNP_CRYPTO_REFRESH):
            self.skipTest('PQC with crypto-refresh support is required')
        home = os.path.join(WORKDIR, 'migrate_pqc_home')
        os.mkdir(home, 0o700)
        ret, _, err = run_proc(RNPK, ['--homedir', home, '--password', PASSWORD,
                                      '--userid', 'migrate-v4@rnp', '--generate-key',
                                      '--numbits', '1024', '--s2k-iterations', '65536'])
        self.assertEqual(ret, 0, 'key generation failed: ' + err)
        pubpath = os.path.join(home, 'pubring.gpg')
        secpath = os.path.join(home, 'secring.gpg')
        pub_before = read_file_bytes(pubpath)
        sec_before = read_file_bytes(secpath)

        # dry run reports what would be done without changing the keyrings
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--migrate-pqc', '--dry-run',
                                        '--batch'])
        self.assertEqual(ret, 0, 'migration dry run failed: ' + err)
        self.assertRegex(out, r'(?s)^.*version 4 \(dry run\).*$')
        self.assertRegex(out, r'(?s)^.*would create a version 6 successor key.*$')
        self.assertRegex(out, r'(?s)^.*would copy user ID: migrate-v4@rnp.*$')
        self.assertRegex(out, r'(?s)^.*would cross-certify the current key and the successor key.*$')
        self.assertRegex(out, r'(?s)^.*would print the commands to publish the new key.*$')
        self.assertEqual(read_file_bytes(pubpath), pub_before)
        self.assertEqual(read_file_bytes(secpath), sec_before)

        # batch mode without a password source skips the protected key
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--migrate-pqc', '--batch'])
        self.assertEqual(ret, 0, 'batch migration without password failed: ' + err)
        self.assertRegex(out, r'(?s)^.*skipped: protected key requires --password or --pass-fd in batch mode.*$')
        self.assertEqual(read_file_bytes(pubpath), pub_before)
        self.assertEqual(read_file_bytes(secpath), sec_before)

        # migrate the version 4 key
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--migrate-pqc', '--batch',
                                        '--password', PASSWORD])
        self.assertEqual(ret, 0, 'migration failed: ' + err)
        self.assertRegex(out, r'(?s)^.*created version 6 successor key [0-9A-F]{64}.*$')
        self.assertRegex(out, r'(?s)^.*copied user ID: migrate-v4@rnp.*$')
        self.assertRegex(out, r'(?s)^.*cross-certification: [0-9A-F]{40} signed [0-9A-F]{64} and [0-9A-F]{64} signed [0-9A-F]{40}.*$')
        self.assertRegex(out, r"(?s)^.*to publish the new key:\s+rnpkeys --homedir '[^']*' --export-key [0-9A-F]{64}.*$")
        m = re.search(r'created version 6 successor key ([0-9A-F]{64})', out)
        self.assertIsNotNone(m, 'successor fingerprint was not reported')
        successor = m.group(1)

        # the migrated keyring validates and carries the post-quantum keys
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--list-keys'])
        self.assertEqual(ret, 0, 'key listing failed: ' + err)
        self.assertRegex(out, r'(?s)^.*ML-DSA-65\+ED25519.*$')
        self.assertRegex(out, r'(?s)^.*ML-KEM-768\+X25519.*$')
        self.assertNotRegex(out, r'(?s)^.*\[INVALID\].*$')

        # signing, encryption and decryption work with the successor key
        src, sig, enc, dec = reg_workfiles('migrate_pqc', '.txt', '.sig', '.pgp', '.dec')
        random_text(src, 100)
        ret, _, err = run_proc(RNP, ['--homedir', home, '--password', PASSWORD, '-u',
                                     successor, '--sign', '--detach', '--output', sig, src])
        self.assertEqual(ret, 0, 'signing with the successor failed: ' + err)
        ret, _, err = run_proc(RNP, ['--homedir', home, '--verify', '--source', src, sig])
        self.assertEqual(ret, 0, 'verifying with the successor failed: ' + err)
        ret, _, err = run_proc(RNP, ['--homedir', home, '--encrypt', '--recipient',
                                     successor, '--output', enc, src])
        self.assertEqual(ret, 0, 'encryption to the successor failed: ' + err)
        ret, _, err = run_proc(RNP, ['--homedir', home, '-d', '--password', PASSWORD,
                                     '--output', dec, enc])
        self.assertEqual(ret, 0, 'decryption with the successor failed: ' + err)
        compare_files(src, dec, 'decrypted data mismatch')
        remove_files(sig, enc, dec)

        # a second run reports the migration as already done
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--migrate-pqc', '--batch',
                                        '--password', PASSWORD])
        self.assertEqual(ret, 0, 'second migration failed: ' + err)
        self.assertRegex(out, r'(?s)^.*skipped: already has cross-certified version 6 successor key [0-9A-F]{64}.*$')
        self.assertRegex(out, r'(?s)^.*skipped: already has ML-DSA-65\+ED25519 signing key [0-9A-F]{64} and ML-KEM-768\+X25519 encryption subkey [0-9A-F]{64}.*$')

        # public-only keys are reported and skipped
        pubhome = os.path.join(WORKDIR, 'migrate_pqc_pub')
        os.mkdir(pubhome, 0o700)
        with open(os.path.join(pubhome, 'pubring.gpg'), 'wb') as f:
            f.write(pub_before)
        ret, out, err = run_proc(RNPK, ['--homedir', pubhome, '--migrate-pqc', '--batch'])
        self.assertEqual(ret, 0, 'public-only migration failed: ' + err)
        self.assertRegex(out, r'(?s)^.*skipped: no secret key.*$')
        self.assertEqual(read_file_bytes(os.path.join(pubhome, 'pubring.gpg')), pub_before)

        # revoked keys are reported and skipped
        revhome = os.path.join(WORKDIR, 'migrate_pqc_revoked')
        os.mkdir(revhome, 0o700)
        ret, _, err = run_proc(RNPK, ['--homedir', revhome, '--password', PASSWORD,
                                      '--userid', 'migrate-revoked@rnp', '--generate-key',
                                      '--numbits', '1024', '--s2k-iterations', '65536'])
        self.assertEqual(ret, 0, 'revoked key generation failed: ' + err)
        ret, _, err = run_proc(RNPK, ['--homedir', revhome, '--password', PASSWORD,
                                      '--revoke-key', 'migrate-revoked@rnp', '--force'])
        self.assertEqual(ret, 0, 'key revocation failed: ' + err)
        ret, out, err = run_proc(RNPK, ['--homedir', revhome, '--migrate-pqc', '--batch',
                                        '--password', PASSWORD])
        self.assertEqual(ret, 0, 'revoked key migration failed: ' + err)
        self.assertRegex(out, r'(?s)^.*skipped: key is revoked.*$')

    def test_rnpkeys_migrate_pqc_invalid_successor(self):
        '''A version 6 certificate whose user ID contains a bogus signature
        packet naming the old key in its issuer fingerprint subpacket must not
        be mistaken for a cross-certified successor.'''
        if not (RNP_PQC and RNP_CRYPTO_REFRESH):
            self.skipTest('PQC with crypto-refresh support is required')
        import base64
        home = os.path.join(WORKDIR, 'migrate_forged_home')
        os.mkdir(home, 0o700)
        victim = 'forged-victim@rnp'
        ret, _, err = run_proc(RNPK, ['--homedir', home, '--password', PASSWORD,
                                      '--userid', victim, '--generate-key',
                                      '--numbits', '1024', '--s2k-iterations', '65536'])
        self.assertEqual(ret, 0, 'key generation failed: ' + err)
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--list-keys=json', victim])
        self.assertEqual(ret, 0, err)
        old_fpr = bytes.fromhex(json.loads(out)['keys'][0]['fingerprint'].lower())
        self.assertEqual(len(old_fpr), 20)
        ret, old_cert, err = run_proc(RNPK, ['--homedir', home, '--export-key', victim])
        self.assertEqual(ret, 0, err)

        cand_tsk, cand_forged, cert_file = reg_workfiles(
            'forged_successor', '.tsk', '.forged.bin', '.old.asc')
        ret, tsk_text, err = run_proc(RNPSOP, ['generate-key', '--profile=rfc9580',
                                               'Candidate <candidate@rnp>'])
        self.assertEqual(ret, 0, err)
        with open(cand_tsk, 'w') as f:
            f.write(tsk_text)
        ret, cert_text, err = run_proc(RNPSOP, ['extract-cert', cand_tsk])
        self.assertEqual(ret, 0, err)
        # certify the old user ID with the candidate key (a normal third-party
        # certification, merged into the victim's key on import)
        ret, certified, err = run_proc(RNPSOP,
                                       ['certify-userid', '--userid=' + victim, cand_tsk],
                                       stdin=old_cert)
        self.assertEqual(ret, 0, err)
        with open(cert_file, 'w') as f:
            f.write(certified)
        # decode the candidate certificate and insert a bogus certification
        # packet whose issuer fingerprint subpacket names the old key; its
        # signature is not valid for any key
        lines = cert_text.splitlines()
        b64 = []
        inside = False
        for line in lines:
            if line.startswith('-----BEGIN'):
                inside = True
                continue
            if line.startswith('-----END'):
                break
            if inside and line and not line.startswith('='):
                b64.append(line.strip())
        cand = base64.b64decode(''.join(b64))
        pkts = []
        i = 0
        while i < len(cand):
            start = i
            o = cand[i]
            i += 1
            if o & 0x40:
                tag = o & 0x3f
                b = cand[i]
                i += 1
                if b < 192:
                    ln = b
                elif b < 224:
                    ln = ((b - 192) << 8) + cand[i] + 192
                    i += 1
                elif b == 255:
                    ln = int.from_bytes(cand[i:i + 4], 'big')
                    i += 4
                else:
                    self.fail('unexpected partial packet length')
            else:
                tag = (o >> 2) & 0x0f
                lt = o & 3
                if lt == 0:
                    ln = cand[i]
                    i += 1
                elif lt == 1:
                    ln = int.from_bytes(cand[i:i + 2], 'big')
                    i += 2
                elif lt == 2:
                    ln = int.from_bytes(cand[i:i + 4], 'big')
                    i += 4
                else:
                    ln = len(cand) - i
            i += ln
            pkts.append((tag, cand[start:i]))
        hs = bytes([22, 33, 4]) + old_fpr
        us = bytes([9, 16]) + old_fpr[-8:]
        body = (bytes([4, 0x10, 22, 8]) + len(hs).to_bytes(2, 'big') + hs +
                len(us).to_bytes(2, 'big') + us + b'\x00\x00' +
                b'\x00\x01\x01' + b'\x00\x01\x01')
        self.assertLess(len(body), 192)
        forged_sig = bytes([0xC2, len(body)]) + body
        forged = b''
        inserted = False
        for tag, raw in pkts:
            forged += raw
            if tag == 13 and not inserted:
                forged += forged_sig
                inserted = True
        self.assertTrue(inserted, 'candidate certificate has no user ID packet')
        with open(cand_forged, 'wb') as f:
            f.write(forged)

        ret, _, err = run_proc(RNPK, ['--homedir', home, '--import-keys', cert_file])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(RNPK, ['--homedir', home, '--import-keys', cand_forged])
        self.assertEqual(ret, 0, err)
        # the bogus certification is listed, but invalid
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--list-keys', '--with-sigs'])
        self.assertEqual(ret, 0, err)
        self.assertIn('[invalid]', out)

        # the invalid issuer fingerprint must not suppress the migration
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--migrate-pqc', '--dry-run',
                                        '--batch', '--notty'])
        self.assertEqual(ret, 0, err)
        self.assertNotIn('already has cross-certified version 6 successor key', out)
        self.assertIn('would create a version 6 successor key', out)

    def test_rnpkeys_migrate_pqc_export_command_quoting(self):
        '''The published export command shell-quotes the homedir path.'''
        if not (RNP_PQC and RNP_CRYPTO_REFRESH):
            self.skipTest('PQC with crypto-refresh support is required')
        home = os.path.join(WORKDIR, "migrate'q$x_home")
        os.mkdir(home, 0o700)
        ret, _, err = run_proc(RNPK, ['--homedir', home, '--password', PASSWORD,
                                      '--userid', 'migrate-quote@rnp', '--generate-key',
                                      '--numbits', '1024', '--s2k-iterations', '65536'])
        self.assertEqual(ret, 0, 'key generation failed: ' + err)
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--migrate-pqc', '--batch',
                                        '--password', PASSWORD])
        self.assertEqual(ret, 0, 'migration failed: ' + err)
        quoted = "'" + home.replace("'", "'\\''") + "'"
        self.assertIn('to publish the new key:\n    rnpkeys --homedir ' + quoted +
                      ' --export-key ', out)

    def test_rnpkeys_keygen_invalid_parameters(self):
        # Pass invalid numbits
        ret, _, err = run_proc(RNPK, ['--numbits', 'wrong', '--homedir', RNPDIR, '--password', 'password',
                                      '--userid', 'wrong', '--generate-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong bits value: wrong.*')
        # Too small
        ret, _, err = run_proc(RNPK, ['--numbits', '768', '--homedir', RNPDIR, '--password', 'password',
                                      '--userid', '768', '--generate-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong bits value: 768.*')
        # Wrong hash algorithm
        ret, _, err = run_proc(RNPK, ['--hash', 'BAD_HASH', '--homedir', RNPDIR, '--password', 'password',
                                      '--userid', 'bad_hash', '--generate-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Unsupported hash algorithm: BAD_HASH.*')
        # Wrong S2K iterations
        ret, _, err = run_proc(RNPK, ['--s2k-iterations', 'WRONG_ITER', '--homedir', RNPDIR, '--password', 'password',
                                      '--userid', 'wrong_iter', '--generate-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Wrong iterations value: WRONG_ITER.*')
        # Wrong S2K msec
        ret, _, err = run_proc(RNPK, ['--s2k-msec', 'WRONG_MSEC', '--homedir', RNPDIR, '--password', 'password',
                                      '--userid', 'wrong_msec', '--generate-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Invalid s2k msec value: WRONG_MSEC.*')
        # Wrong cipher
        ret, _, err = run_proc(RNPK, ['--cipher', 'WRONG_AES', '--homedir', RNPDIR, '--password', 'password',
                                      '--userid', 'wrong_aes', '--generate-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Unsupported encryption algorithm: WRONG_AES.*Failed to process argument --cipher.*')

    def test_generate_multiple_rsa_key__check_if_available(self):
        '''
        Generate multiple RSA keys and check if they are all available
        '''
        clear_keyrings()
        # Generate 5 keys with different user ids
        for i in range(0, 5):
            # generate the next key
            pipe = pswd_pipe(PASSWORD)
            userid = str(i) + '@rnp-multiple'
            ret, _, _ = run_proc(RNPK, ['--numbits', '2048', '--homedir', RNPDIR, '--s2k-msec', '100',
                                        '--cipher', 'AES-128', '--pass-fd', str(pipe), '--userid', userid,
                                        '--generate-key'])
            os.close(pipe)
            self.assertEqual(ret, 0, KEY_GEN_FAILED)
            # list keys using the rnpkeys, checking whether it reports correct key
            # number
            ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
            self.assertEqual(ret, 0, KEY_LIST_FAILED)
            match = re.match(RE_MULTIPLE_KEY_LIST, out)
            self.assertTrue(match, KEY_LIST_WRONG)
            self.assertEqual(match.group(1), str((i + 1) * 2), 'wrong key count')

        # Checking the 5 keys output
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, RE_MULTIPLE_KEY_5, KEY_LIST_WRONG)

        # Cleanup and return
        clear_keyrings()

    def test_generate_key_with_gpg_import_to_rnp(self):
        '''
        Generate key with GnuPG and import it to rnp
        '''
        # Generate key in GnuPG
        statusfile = os.path.join(WORKDIR, "gpg-status")
        ret, _, _ = run_proc(GPG, ['--batch',
                                   GPG_LOOPBACK,
                                   '--homedir', GPGHOME, '--passphrase',
                                   '', '--status-file', statusfile,
                                       '--quick-generate-key', 'rsakey@gpg', 'rsa'])
        self.assertEqual(ret, 0, 'gpg key generation failed')
        # Getting fingerprint of the generated key
        with open(statusfile, 'r') as status:
            match = re.search(RE_GPG_GENERATED_KEY_FPR, status.read(), re.MULTILINE)
        self.assertTrue(match, 'wrong gpg status output')
        keyfp = match.group(1)
        # Exporting generated public key
        ret, out, err = run_proc(
            GPG, ['--batch', '--homedir', GPGHOME, '--armor', '--export', keyfp])
        self.assertEqual(ret, 0, 'gpg : public key export failed')
        pubpath = os.path.join(RNPDIR, keyfp + '-pub.asc')
        with open(pubpath, 'w+') as f:
            f.write(out)
        # Exporting generated secret key
        ret, out, err = run_proc(
            GPG, ['--batch', '--homedir', GPGHOME, '--armor', '--export-secret-key', keyfp])
        self.assertEqual(ret, 0, 'gpg : secret key export failed')
        secpath = os.path.join(RNPDIR, keyfp + '-sec.asc')
        with open(secpath, 'w+') as f:
            f.write(out)
        # Importing public key to rnp
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', pubpath])
        self.assertEqual(ret, 0, 'rnp : public key import failed')
        # Importing secret key to rnp
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', secpath])
        self.assertEqual(ret, 0, 'rnp : secret key import failed')

    def test_generate_with_rnp_import_to_gpg(self):
        '''
        Generate key with RNP and export it and then import to GnuPG
        '''
        # Open pipe for password
        pipe = pswd_pipe(PASSWORD)
        # Run key generation
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', str(pipe),
                                    '--userid', 'rsakey@rnp', '--generate-key'])
        os.close(pipe)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Export key
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'rsakey@rnp'])
        self.assertEqual(ret, 0, 'key export failed')
        pubpath = os.path.join(RNPDIR, 'rnpkey-pub.asc')
        with open(pubpath, 'w+') as f:
            f.write(out)
        # Import key with GPG
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import',
                                   path_for_gpg(pubpath)])
        self.assertEqual(ret, 0, 'gpg : public key import failed')

    def test_generate_to_kbx(self):
        '''
        Generate KBX with RNP and ensurethat the key can be read with GnuPG
        '''
        if not RNP_G10:
            self.skipTest("No G10 key store support")
        clear_keyrings()
        pipe = pswd_pipe(PASSWORD)
        kbx_userid_tracker = 'kbx_userid_tracker@rnp'
        # Run key generation
        ret, out, _ = run_proc(RNPK, ['--gen-key', '--keystore-format', 'GPG21',
                                      '--userid', kbx_userid_tracker, '--homedir',
                                      RNPDIR, '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Read KBX with GPG
        ret, out, _ = run_proc(GPG, ['--homedir', path_for_gpg(RNPDIR), '--list-keys'])
        self.assertEqual(ret, 0, 'gpg : failed to read KBX')
        self.assertIn(kbx_userid_tracker, out, 'gpg : failed to read expected key from KBX')
        clear_keyrings()

    def test_generate_protection_pass_fd(self):
        '''
        Generate key with RNP, using the --pass-fd parameter, and make sure key is encrypted
        '''
        clear_keyrings()
        # Open pipe for password
        pipe = pswd_pipe(PASSWORD)
        # Run key generation
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', str(pipe),
                                    '--userid', KEY_ENC_RNP, '--generate-key'])
        os.close(pipe)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Check packets using the gpg
        params = ['--homedir', RNPDIR, '--list-packets', os.path.join(RNPDIR, SECRING)]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, RE_RNP_ENCRYPTED_KEY, 'wrong encrypted secret key listing')

    def test_generate_protection_stdin(self):
        '''
        Generate key with RNP, answering the password prompts on stdin, and make sure key is encrypted
        '''
        clear_keyrings()
        # The password is requested twice for the primary key, then the reuse of the same
        # password for the subkey(s) is confirmed. --notty keeps the prompts on the
        # process pipes instead of the controlling terminal, so the test does not
        # touch the terminal it is run from (#1034).
        stdin = PASSWORD + '\n' + PASSWORD + '\n' + 'y\n'
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--userid', KEY_ENC_RNP,
                                    '--notty', '--generate-key'], stdin)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Check packets using the rnp
        params = ['--homedir', RNPDIR, '--list-packets', os.path.join(RNPDIR, SECRING)]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, RE_RNP_ENCRYPTED_KEY, 'wrong encrypted secret key listing')
        # The key must be protected with the password passed via stdin: unlock it and sign
        src, sig, ver = reg_workfiles('cleartext', '.txt', '.sig', '.ver')
        random_text(src, 1000)
        rnp_sign_file(src, sig, [KEY_ENC_RNP], [PASSWORD])
        rnp_verify_file(sig, ver, KEY_ENC_RNP)
        compare_files(src, ver, 'rnp verified data differs')
        clear_workfiles()

    def test_generate_protection_password(self):
        '''
        Generate key with RNP, using the --password parameter, and make sure key is encrypted
        '''
        clear_keyrings()
        params = ['--homedir', RNPDIR, '--password', 'password', '--userid', KEY_ENC_RNP, '--generate-key']
        ret, _, _ = run_proc(RNPK, params)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Check packets using the gpg
        params = ['--homedir', RNPDIR, '--list-packets', os.path.join(RNPDIR, SECRING)]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, RE_RNP_ENCRYPTED_KEY, 'wrong encrypted secret key listing')

    def test_generate_unprotected_key(self):
        '''
        Generate key with RNP, using the --password parameter, and make sure key is encrypted
        '''
        clear_keyrings()
        params = ['--homedir', RNPDIR, '--password=', '--userid', KEY_ENC_RNP, '--generate-key']
        ret, _, _ = run_proc(RNPK, params)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Check packets using the gpg
        params = ['--homedir', RNPDIR, '--list-packets', os.path.join(RNPDIR, SECRING)]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertNotRegex(out, RE_RNP_ENCRYPTED_KEY, 'wrong unprotected secret key listing')

    def test_generate_preferences(self):
        pipe = pswd_pipe(PASSWORD)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', str(pipe), '--userid',
                                    'eddsa_25519_prefs', '--generate-key', '--expert'], '22\n')
        os.close(pipe)
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(RNP, ['--list-packets', os.path.join(RNPDIR, PUBRING)])
        self.assertRegex(out, r'.*preferred symmetric algorithms: AES-256, AES-192, AES-128 \(9, 8, 7\).*')
        self.assertRegex(out, r'.*preferred hash algorithms: SHA256, SHA384, SHA512, SHA224 \(8, 9, 10, 11\).*')

    def test_import_signatures(self):
        clear_keyrings()
        RE_SIG_2_UNCHANGED = r'(?s)^.*Import finished: 0 new signatures, 2 unchanged, 0 unknown.*'
        # Import command without the path parameter
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-sigs'])
        self.assertNotEqual(ret, 0, 'Sigs import without file failed')
        self.assertRegex(err, r'(?s)^.*Import path isn\'t specified.*', 'Sigs import without file wrong output')
        # Import command with invalid path parameter
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-sigs', data_path('test_key_validity/alice-rev-no-file.pgp')])
        self.assertNotEqual(ret, 0, 'Sigs import with invalid path failed')
        self.assertRegex(err, r'(?s)^.*Failed to create input for .*', 'Sigs import with invalid path wrong output')
        # Try to import signature to empty keyring
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-sigs', data_path('test_key_validity/alice-rev.pgp')])
        self.assertEqual(ret, 0, 'Alice key rev import failed')
        self.assertRegex(err, r'(?s)^.*Import finished: 0 new signatures, 0 unchanged, 1 unknown.*', 'Alice key rev import wrong output')
        # Import Basil's key
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/basil-pub.asc')])
        self.assertEqual(ret, 0, 'Basil key import failed')
        # Try to import Alice's signatures with Basil's key only
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/alice-sigs.pgp')])
        self.assertEqual(ret, 0, 'Alice sigs import failed')
        self.assertRegex(err, r'(?s)^.*Import finished: 0 new signatures, 0 unchanged, 2 unknown.*', 'Alice sigs import wrong output')
        # Import Alice's key without revocation/direct-key signatures
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_PUB)])
        self.assertEqual(ret, 0, ALICE_IMPORT_FAIL)
        # Import key revocation signature
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-sigs', data_path('test_key_validity/alice-rev.pgp')])
        self.assertEqual(ret, 0, 'Alice key rev import failed')
        self.assertRegex(err, RE_SIG_1_IMPORT, 'Alice key rev import wrong output')
        # Import direct-key signature
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/alice-revoker-sig.pgp')])
        self.assertEqual(ret, 0, 'Alice direct-key sig import failed')
        self.assertRegex(err, RE_SIG_1_IMPORT, 'Alice direct-key sig import wrong output')
        # Try to import two signatures again
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/alice-sigs.pgp')])
        self.assertEqual(ret, 0, 'Alice sigs reimport failed')
        self.assertRegex(err, RE_SIG_2_UNCHANGED, 'Alice sigs file reimport wrong output')
        # Import two signatures again via stdin
        stext = file_text(data_path('test_key_validity/alice-sigs.asc'))
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', '-'], stext)
        self.assertEqual(ret, 0, 'Alice sigs stdin reimport failed')
        self.assertRegex(err, RE_SIG_2_UNCHANGED, 'Alice sigs stdin reimport wrong output')
        # Import two signatures via env variable
        os.environ["SIG_FILE"] = stext
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', 'env:SIG_FILE'])
        self.assertEqual(ret, 0, 'Alice sigs env reimport failed')
        self.assertRegex(err, RE_SIG_2_UNCHANGED, 'Alice sigs var reimport wrong output')
        # Try to import malformed signatures
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/alice-sigs-malf.pgp')])
        self.assertNotEqual(ret, 0, 'Alice malformed sigs import failed')
        self.assertRegex(err, r'(?s)^.*Failed to import signatures from .*', 'Alice malformed sigs wrong output')

    def test_export_revocation(self):
        clear_keyrings()
        OUT_NO_REV = 'no-revocation.pgp'
        OUT_ALICE_REV = 'alice-revocation.pgp'
        # Import Alice's public key and be unable to export revocation
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_PUB)])
        self.assertEqual(ret, 0, ALICE_IMPORT_FAIL)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', 'alice'])
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*Revoker secret key not found.*', 'Wrong pubkey revocation export output')
        # Import Alice's secret key and subkey
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_SEC)])
        self.assertEqual(ret, 0, 'Alice secret key import failed')
        # Attempt to export revocation without specifying key
        pipe = pswd_pipe(PASSWORD)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*You need to specify key to generate revocation for.*', 'Wrong no key revocation export output')
        # Attempt to export revocation for unknown key
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', 'basil'])
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*Key matching \'basil\' not found.*', 'Wrong unknown key revocation export output')
        # Attempt to export revocation for subkey
        pipe = pswd_pipe(PASSWORD)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', 'DD23CEB7FEBEFF17'])
        os.close(pipe)
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*Key matching \'DD23CEB7FEBEFF17\' not found.*', 'Wrong subkey revocation export output')
        # Attempt to export revocation with too broad search
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/basil-sec.asc')])
        self.assertEqual(ret, 0, 'Basil secret key import failed')
        pipe = pswd_pipe(PASSWORD)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', 'rnp', '--pass-fd', str(pipe),
                                      '--output', OUT_NO_REV, '--force'])
        os.close(pipe)
        self.assertNotEqual(ret, 0, 'Failed to fail to export revocation')
        self.assertFalse(os.path.isfile(OUT_NO_REV), 'Failed to fail to export revocation')
        self.assertRegex(err, r'(?s)^.*Ambiguous input: too many keys found for \'rnp\'.*', 'Wrong revocation export output')
        # Finally successfully export revocation
        pipe = pswd_pipe(PASSWORD)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', '0451409669FFDE3C', '--pass-fd', str(pipe),
                                    '--output', OUT_ALICE_REV, '--overwrite'])
        os.close(pipe)
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(OUT_ALICE_REV))
        with open(OUT_ALICE_REV, "rb") as armored:
            self.assertRegex(armored.read().decode('utf-8'), r'-----END PGP PUBLIC KEY BLOCK-----\r\n$', 'Armor tail not found')
        # Check revocation contents
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', OUT_ALICE_REV])
        self.assertEqual(ret, 0)
        self.assertNotEqual(len(out), 0)
        match = re.match(RE_RNP_REVOCATION_SIG, out)
        self.assertTrue(match, 'Wrong revocation signature contents')
        self.assertEqual(match.group(1).strip(), '0 (No reason)', 'Wrong revocation signature reason')
        self.assertEqual(match.group(2).strip(), '', 'Wrong revocation signature message')
        # Make sure it can be imported back
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-sigs', OUT_ALICE_REV])
        self.assertEqual(ret, 0, 'Failed to import revocation back')
        self.assertRegex(err, RE_SIG_1_IMPORT, 'Revocation import wrong output')
        # Make sure file will not be overwritten with --force parameter
        with open(OUT_ALICE_REV, 'w+') as f:
            f.truncate(10)
        pipe = pswd_pipe(PASSWORD)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', '0451409669FFDE3C', '--pass-fd', str(pipe), '--output', OUT_ALICE_REV, '--force', '--notty'], '\n\n')
        os.close(pipe)
        self.assertNotEqual(ret, 0, 'Revocation was overwritten with --force')
        self.assertEqual(10, os.stat(OUT_ALICE_REV).st_size, 'Revocation was overwritten with --force')
        # Make sure file will not be overwritten without --overwrite parameter
        pipe = pswd_pipe(PASSWORD)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', '0451409669FFDE3C', '--pass-fd', str(pipe), '--output', OUT_ALICE_REV, '--notty'], '\n\n')
        os.close(pipe)
        self.assertNotEqual(ret, 0, 'Revocation was overwritten without --overwrite and --force')
        self.assertTrue(os.path.isfile(OUT_ALICE_REV), 'Revocation was overwritten without --overwrite')
        self.assertEqual(10, os.stat(OUT_ALICE_REV).st_size, 'Revocation was overwritten without --overwrite')
        # Make sure file will be overwritten with --overwrite parameter
        pipe = pswd_pipe(PASSWORD)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', '0451409669FFDE3C', '--pass-fd', str(pipe), '--output', OUT_ALICE_REV, '--overwrite'])
        os.close(pipe)
        self.assertEqual(ret, 0)
        self.assertGreater(os.stat(OUT_ALICE_REV).st_size, 10)
        # Create revocation with wrong code - 'no longer valid' (which is usable only for userid)
        pipe = pswd_pipe(PASSWORD)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', 'alice', '--rev-type', 'no longer valid',
                                      '--pass-fd', str(pipe), '--output', OUT_NO_REV, '--force'])
        os.close(pipe)
        self.assertNotEqual(ret, 0, 'Failed to use wrong revocation reason')
        self.assertFalse(os.path.isfile(OUT_NO_REV))
        self.assertRegex(err, r'(?s)^.*Wrong key revocation code: 32.*', 'Wrong revocation export output')
        # Create revocation without rev-code parameter
        pipe = pswd_pipe(PASSWORD)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', 'alice', '--pass-fd', str(pipe),
                                      '--output', OUT_NO_REV, '--force', '--rev-type'])
        os.close(pipe)
        self.assertNotEqual(ret, 0, 'Failed to use rev-type without parameter')
        self.assertFalse(os.path.isfile(OUT_NO_REV), 'Failed to use rev-type without parameter')
        # Create another revocation with custom code/reason
        revcodes = {"0": "0 (No reason)", "1": "1 (Superseded)", "2": "2 (Compromised)",
                    "3": "3 (Retired)", "no": "0 (No reason)", "superseded": "1 (Superseded)",
                    "compromised": "2 (Compromised)", "retired": "3 (Retired)"}
        for revcode in revcodes:
            revreason = 'Custom reason: ' + revcode
            pipe = pswd_pipe(PASSWORD)
            ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-rev', '0451409669FFDE3C', '--pass-fd', str(pipe),
                                        '--output', OUT_ALICE_REV, '--overwrite', '--rev-type', revcode, '--rev-reason', revreason])
            os.close(pipe)
            self.assertEqual(ret, 0, 'Failed to export revocation with code ' + revcode)
            self.assertTrue(os.path.isfile(OUT_ALICE_REV), 'Failed to export revocation with code ' + revcode)
            # Check revocation contents
            with open(OUT_ALICE_REV, "rb") as armored:
                self.assertRegex(armored.read().decode('utf-8'), r'-----END PGP PUBLIC KEY BLOCK-----\r\n$', 'Armor tail not found')
            ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', OUT_ALICE_REV])
            self.assertEqual(ret, 0, 'Failed to list exported revocation packets')
            self.assertNotEqual(len(out), 0, 'Failed to list exported revocation packets')
            match = re.match(RE_RNP_REVOCATION_SIG, out)
            self.assertTrue(match)
            self.assertEqual(match.group(1).strip(), revcodes[revcode], 'Wrong revocation signature revcode')
            self.assertEqual(match.group(2).strip(), revreason, 'Wrong revocation signature reason')
            # Make sure it is also imported back
            ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-sigs', OUT_ALICE_REV])
            self.assertEqual(ret, 0)
            self.assertRegex(err, RE_SIG_1_IMPORT, 'Revocation import wrong output')
            # Now let's import it with GnuPG
            gpg_import_pubring(data_path(KEY_ALICE_PUB))
            ret, _, err = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', OUT_ALICE_REV])
            self.assertEqual(ret, 0, 'gpg signature revocation import failed')
            self.assertRegex(err, RE_GPG_REVOCATION_IMPORT, 'Wrong gpg revocation import output')

        os.remove(OUT_ALICE_REV)
        clear_keyrings()

    def test_import_keys(self):
        clear_keyrings()
        KEY_BOTH = data_path('test_stream_key_merge/key-both.asc')
        # try to import non-existing file
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', data_path('thiskeyfiledoesnotexist')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Failed to create input for .*thiskeyfiledoesnotexist.*')
        # try malformed file
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', data_path('test_key_validity/alice-sigs-malf.pgp')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*failed to import key\(s\) from .*' +
                         path_regex(data_path('test_key_validity/alice-sigs-malf.pgp')) +
                         r', stopping\..*')
        self.assertRegex(err, r'(?s)^.*Import finished: 0 keys processed, 0 new public keys, 0 new secret keys, 0 updated, 0 unchanged\..*')
        # try --import
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_PUB)])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, 2 new public keys, 0 new secret keys, 0 updated, 0 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_PUB)])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, 0 new public keys, 0 new secret keys, 0 updated, 2 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', KEY_BOTH])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 6 keys processed, 3 new public keys, 3 new secret keys, 0 updated, 0 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', KEY_BOTH])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 6 keys processed, 0 new public keys, 0 new secret keys, 0 updated, 6 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/alice-sign-sub-exp-pub.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, 1 new public keys, 0 new secret keys, 1 updated, 0 unchanged\..*')
        clear_keyrings()
        # try --import-key
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', data_path(KEY_ALICE_SUB_PUB)])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, 2 new public keys, 0 new secret keys, 0 updated, 0 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', data_path(KEY_ALICE_SUB_PUB)])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, 0 new public keys, 0 new secret keys, 0 updated, 2 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', KEY_BOTH])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 6 keys processed, 3 new public keys, 3 new secret keys, 0 updated, 0 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', KEY_BOTH])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 6 keys processed, 0 new public keys, 0 new secret keys, 0 updated, 6 unchanged\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', data_path('test_key_validity/alice-sign-sub-exp-pub.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, 1 new public keys, 0 new secret keys, 1 updated, 0 unchanged\..*')
        clear_keyrings()

    def test_import_keys_verbose(self):
        """Issue #1146: with --verbose rnpkeys must tell which key it is processing, so a
        failure in the middle of a multi-key import can be traced to the specific key."""
        # --verbose must be listed in the usage
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--help'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*--verbose\s+Print additional information.*$')

        # Build a file with a valid key followed by a malformed one
        with open(data_path(KEY_ALICE_PUB), 'rb') as f:
            alice = f.read().decode('utf-8')
        lines = alice.splitlines(True)
        malformed = ''.join(lines[:3] + lines[-2:])
        keyfile = reg_workfiles('key-malformed', '.asc')[0]
        with open(keyfile, 'w+') as f:
            f.write(alice + malformed)

        clear_keyrings()
        # Without --verbose there must be no per-key information
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-key', keyfile])
        self.assertEqual(ret, 0, 'import of the partially valid file failed: ' + err)
        self.assertRegex(err, r'(?s)^.*warning: not all data was processed.*$')
        self.assertNotRegex(err, r'(?s)^.*Processing key.*$')
        self.assertNotRegex(err, r'(?s)^.*Stopped at key.*$')

        clear_keyrings()
        qfile = r"'" + path_regex(keyfile) + r"'"
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--verbose', '--import-key', keyfile])
        self.assertEqual(ret, 0, 'verbose import of the partially valid file failed: ' + err)
        self.assertRegex(err, r'(?s)^.*Importing keys from ' + qfile + r'.*$')
        self.assertRegex(err, r'(?s)^.*Processing key 1 from ' + qfile + r'.*$')
        self.assertRegex(err, r'(?s)^.*warning: not all data was processed.*' +
                         r'Stopped at key 2 from ' + qfile +
                         r', which follows the key with fingerprint [0-9a-f]{40}\..*$')
        self.assertNotRegex(err, r'(?s)^.*Processing key 2 from.*$')

        # When the very first key cannot be imported, there is no preceding key to name
        malf = data_path('test_key_validity/alice-sigs-malf.pgp')
        qmalf = r"'" + path_regex(malf) + r"'"
        clear_keyrings()
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--verbose', '--import-key', malf])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*failed to import key\(s\) from ' + path_regex(malf) +
                         r', stopping..*$')
        self.assertRegex(err, r'(?s)^.*Stopped at key 1 from ' + qmalf +
                         r', no keys were processed before it..*$')
        self.assertNotRegex(err, r'(?s)^.*Processing key.*$')

        # A clean import must not announce a key which does not exist in the input
        clear_keyrings()
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--verbose', '--import-key',
                                      data_path(KEY_ALICE_PUB)])
        self.assertEqual(ret, 0, 'verbose import of the valid key failed: ' + err)
        self.assertRegex(err, r'(?s)^.*Processing key 1 from.*$')
        self.assertNotRegex(err, r'(?s)^.*Processing key 2 from.*$')
        clear_keyrings()

    def test_export_keys(self):
        PUB_KEY = r'(?s)^.*' \
            r'-----BEGIN PGP PUBLIC KEY BLOCK-----.*' \
            r'-----END PGP PUBLIC KEY BLOCK-----.*$'
        PUB_KEY_PKTS = r'(?s)^.*' \
            r'Public key packet.*' \
            r'keyid: 0x0451409669ffde3c.*' \
            r'Public subkey packet.*' \
            r'keyid: 0xdd23ceb7febeff17.*$'
        SEC_KEY = r'(?s)^.*' \
            r'-----BEGIN PGP PRIVATE KEY BLOCK-----.*' \
            r'-----END PGP PRIVATE KEY BLOCK-----.*$'
        SEC_KEY_PKTS = r'(?s)^.*' \
            r'Secret key packet.*' \
            r'keyid: 0x0451409669ffde3c.*' \
            r'Secret subkey packet.*' \
            r'keyid: 0xdd23ceb7febeff17.*$'
        KEY_OVERWRITE = r'(?s)^.*' \
            r'File \'.*alice-key.pub.asc\' already exists.*' \
            r'Would you like to overwrite it\? \(y/N\).*' \
            r'Please enter the new filename:.*$'

        clear_keyrings()
        # Import Alice's public key
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_PUB)])
        self.assertEqual(ret, 0)
        # Export all keys (no search pattern)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, PUB_KEY)
        # Attempt to export wrong key
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'boris'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Key\(s\) matching \'boris\' not found\.$')
        # Export it to the stdout
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, PUB_KEY)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', '-'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, PUB_KEY)
        # Export key via --userid parameter
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', '--userid', 'alice'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, PUB_KEY)
        # Export with empty --userid parameter
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', '--userid'])
        self.assertNotEqual(ret, 0)
        # Export it to the file
        kpub, ksec, kren = reg_workfiles('alice-key', '.pub.asc', '.sec.asc', '.pub.ren-asc')
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', kpub])
        self.assertEqual(ret, 0)
        self.assertRegex(file_text(kpub), PUB_KEY)
        # Try to export again to the same file without additional parameters
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', kpub, '--notty'], '\n\n')
        self.assertNotEqual(ret, 0)
        self.assertRegex(out, KEY_OVERWRITE)
        self.assertRegex(err, r'(?s)^.*Operation failed: file \'.*alice-key.pub.asc\' already exists.*$')
        # Try to export with --force parameter
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', kpub, '--force', '--notty'], '\n\n')
        self.assertNotEqual(ret, 0)
        self.assertRegex(out, KEY_OVERWRITE)
        self.assertRegex(err, r'(?s)^.*Operation failed: file \'.*alice-key.pub.asc\' already exists.*$')
        # Export with --overwrite parameter
        with open(kpub, 'w+') as f:
            f.truncate(10)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', kpub, '--overwrite'])
        self.assertEqual(ret, 0)
        # Re-import it, making sure file was correctly overwritten
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', kpub])
        self.assertEqual(ret, 0)
        # Enter 'y' in overwrite prompt
        with open(kpub, 'w+') as f:
            f.truncate(10)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', kpub, '--notty'], 'y\n')
        self.assertEqual(ret, 0)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', kpub])
        self.assertEqual(ret, 0)
        # Enter new filename in overwrite prompt
        with open(kpub, 'w+') as f:
            f.truncate(10)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', kpub, '--notty'], 'n\n' + kren + '\n')
        self.assertEqual(ret, 0)
        self.assertEqual(os.path.getsize(kpub), 10)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', kren])
        self.assertEqual(ret, 0)
        # Attempt to export secret key
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', '--secret', 'alice'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Key\(s\) matching \'alice\' not found\.$')
        # Import Alice's secret key and subkey
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_SEC)])
        self.assertEqual(ret, 0)
        # Make sure secret key is not exported when public is requested
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', 'alice', '--output', ksec])
        self.assertEqual(ret, 0)
        self.assertRegex(file_text(ksec), PUB_KEY)
        ret, out, _ = run_proc(RNP, ['--list-packets', ksec])
        self.assertEqual(ret, 0)
        self.assertRegex(out, PUB_KEY_PKTS)
        # Make sure secret key is correctly exported
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key', '--secret', 'alice', '--output', ksec, '--overwrite'])
        self.assertEqual(ret, 0)
        self.assertRegex(file_text(ksec), SEC_KEY)
        ret, out, _ = run_proc(RNP, ['--list-packets', ksec])
        self.assertEqual(ret, 0)
        self.assertRegex(out, SEC_KEY_PKTS)
        clear_keyrings()

    def test_userid_escape(self):
        clear_keyrings()
        tracker_beginning = 'tracker'
        tracker_end = '@rnp'
        tracker_1 = tracker_beginning + ''.join(map(chr, range(1, 0x10))) + tracker_end
        tracker_2 = tracker_beginning + ''.join(map(chr, range(0x10, 0x20))) + tracker_end
        # Run key generation
        rnp_genkey_rsa(tracker_1)
        rnp_genkey_rsa(tracker_2)
        # Read with rnpkeys
        ret, out_rnp, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, 'rnpkeys : failed to read keystore')
        # Read with GPG
        ret, out_gpg, _ = run_proc(GPG, ['--homedir', path_for_gpg(RNPDIR), '--with-colons', '--list-keys'])
        self.assertEqual(ret, 0, 'gpg : failed to read keystore')
        tracker_rnp = re.findall(r'' + tracker_beginning + '.*' + tracker_end + '', out_rnp)
        tracker_gpg = re.findall(r'' + tracker_beginning + '.*' + tracker_end + '', out_gpg)
        self.assertEqual(len(tracker_rnp), 2, 'failed to find expected rnp userids')
        self.assertEqual(len(tracker_gpg), 2, 'failed to find expected gpg userids')
        self.assertEqual(set(map(decode_string_escape, tracker_rnp)),
                         set(map(decode_string_escape, tracker_gpg)),
                         'userids from rnpkeys and gpg don\'t match')
        clear_keyrings()

    def test_key_revoke(self):
        clear_keyrings()
        # Import Alice's public key and be unable to revoke
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_PUB)])
        self.assertEqual(ret, 0, ALICE_IMPORT_FAIL)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke-key', 'alice'])
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*Revoker secret key not found.*Failed to revoke a key.*')
        # Import Alice's secret key and subkey
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_SEC)])
        self.assertEqual(ret, 0)
        # Attempt to revoke without specifying a key
        pipe = pswd_pipe(PASSWORD)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*You need to specify key or subkey to revoke.*')
        # Attempt to revoke unknown key
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', 'basil'])
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*Key matching \'basil\' not found.*')
        # Attempt to revoke with too broad search
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_validity/basil-sec.asc')])
        self.assertEqual(ret, 0)
        pipe = pswd_pipe(PASSWORD)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', 'rnp', '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertRegex(err, r'(?s)^.*Ambiguous input: too many keys found for \'rnp\'.*')
        # Revoke a primary key
        pipe = pswd_pipe(PASSWORD)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', '0451409669FFDE3C', '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*pub.*, revoked.*73ed cc91 19af c8e2 dbbd cde5 0451 4096 69ff de3c.*')
        # Try again without the '--force' parameter
        pipe = pswd_pipe(PASSWORD)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', '0451409669FFDE3C', '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*Error: key \'0451409669FFDE3C\' is revoked already. Use --force to generate another revocation signature.*')
        # Try again with --force parameter
        pipe = pswd_pipe(PASSWORD)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', '0451409669FFDE3C', '--pass-fd', str(pipe), "--force", "--rev-type", "3", "--rev-reason", "Custom"])
        os.close(pipe)
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*pub.*, revoked.*73ed cc91 19af c8e2 dbbd cde5 0451 4096 69ff de3c.*')
        # Revoke a subkey
        pipe = pswd_pipe(PASSWORD)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', 'DD23CEB7FEBEFF17', '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*sub.*, revoked.*a4bb b773 7021 7bca 2307 ad0d dd23 ceb7 febe ff17.*')
        # Try again without the '--force' parameter
        pipe = pswd_pipe(PASSWORD)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', 'DD23CEB7FEBEFF17', '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertNotEqual(ret, 0)
        self.assertEqual(len(out), 0)
        self.assertRegex(err, r'(?s)^.*Error: key \'DD23CEB7FEBEFF17\' is revoked already. Use --force to generate another revocation signature.*', err)
        # Try again with --force parameter
        pipe = pswd_pipe(PASSWORD)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--revoke', 'DD23CEB7FEBEFF17', '--pass-fd', str(pipe), "--force", "--rev-type", "2", "--rev-reason", "Other"])
        os.close(pipe)
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*sub.*, revoked.*a4bb b773 7021 7bca 2307 ad0d dd23 ceb7 febe ff17.*')

    def _test_userid_genkey(self, userid_beginning, weird_part, userid_end, weird_part2=''):
        clear_keyrings()
        USERS = [userid_beginning + weird_part + userid_end]
        if weird_part2:
            USERS.append(userid_beginning + weird_part2 + userid_end)
        # Run key generation
        for userid in USERS:
            rnp_genkey_rsa(userid)
        # Read with GPG
        ret, out, _ = run_proc(GPG, ['--homedir', path_for_gpg(RNPDIR), '--with-colons', '--list-keys', '--charset', CONSOLE_ENCODING])
        self.assertEqual(ret, 0, 'gpg : failed to read keystore')
        tracker_escaped = re.findall(r'' + userid_beginning + '.*' + userid_end + '', out)
        tracker_gpg = set(map(decode_string_escape, tracker_escaped))
        self.assertEqual(tracker_gpg, set(USERS), 'gpg : failed to find expected userids from keystore')
        # Read with rnpkeys
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, 'rnpkeys : failed to read keystore')
        tracker_escaped = re.findall(r'' + userid_beginning + '.*' + userid_end + '', out)
        tracker_rnp = set(map(decode_string_escape, tracker_escaped))
        self.assertEqual(tracker_rnp, set(USERS), 'rnpkeys : failed to find expected userids from keystore')
        clear_keyrings()

    def test_userid_unicode_genkeys(self):
        self._test_userid_genkey('track', WEIRD_USERID_UNICODE_1, 'end', WEIRD_USERID_UNICODE_2)

    def test_userid_special_chars_genkeys(self):
        self._test_userid_genkey('track', WEIRD_USERID_SPECIAL_CHARS, 'end')
        self._test_userid_genkey('track', WEIRD_USERID_SPACE, 'end')
        self._test_userid_genkey('track', WEIRD_USERID_QUOTE, 'end')
        self._test_userid_genkey('track', WEIRD_USERID_SPACE_AND_QUOTE, 'end')

    def test_userid_too_long_genkeys(self):
        clear_keyrings()
        userid = WEIRD_USERID_TOO_LONG
        # Open pipe for password
        pipe = pswd_pipe(PASSWORD)
        # Run key generation
        ret, _, _ = run_proc(RNPK, ['--gen-key', '--userid', userid,
                                    '--homedir', RNPDIR, '--pass-fd', str(pipe)])
        os.close(pipe)
        self.assertNotEqual(ret, 0, 'should have failed on too long id')

    def test_key_remove(self):
        if not RNP_CAST5:
            self.skipTest("No CAST5 support")
        MSG_KEYS_NOT_FOUND = r'Key\(s\) not found\.'
        clear_keyrings()
        # Import public keyring
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(PUBRING_1)])
        self.assertEqual(ret, 0)
        # Remove without parameters
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key'])
        self.assertNotEqual(ret, 0)
        # Remove all imported public keys with subkeys
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', '7bc6709b15c23a4a', '2fcadf05ffa501bb'])
        self.assertEqual(ret, 0)
        # Check that keyring is empty
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(out, MSG_KEYS_NOT_FOUND, 'Invalid no-keys output')
        # Import secret keyring
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('keyrings/1/secring.gpg')])
        self.assertEqual(ret, 0, 'Secret keyring import failed')
        # Remove all secret keys with subkeys
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', '7bc6709b15c23a4a', '2fcadf05ffa501bb', '--force'])
        self.assertEqual(ret, 0, 'Failed to remove 2 secret keys')
        # Check that keyring is empty
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(out, MSG_KEYS_NOT_FOUND, 'Failed to remove secret keys')
        # Import public keyring
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(PUBRING_1)])
        self.assertEqual(ret, 0, 'Public keyring import failed')
        # Remove all subkeys
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key',
                                        '326ef111425d14a5', '54505a936a4a970e', '8a05b89fad5aded1', '1d7e8a5393c997a8', '1ed63ee56fadc34d'])
        self.assertEqual(ret, 0, 'Failed to remove 5 keys')
        # Check that subkeys are removed
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'2 keys found', 'Failed to remove subkeys')
        self.assertFalse(re.search('326ef111425d14a5|54505a936a4a970e|8a05b89fad5aded1|1d7e8a5393c997a8|1ed63ee56fadc34d', out))
        # Remove remaining public keys
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', '7bc6709b15c23a4a', '2fcadf05ffa501bb'])
        self.assertEqual(ret, 0, 'Failed to remove public keys')
        # Try to remove again
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', '7bc6709b15c23a4a'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'Key matching \'7bc6709b15c23a4a\' not found\.', 'Unexpected result')
        # Check that keyring is empty
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertRegex(out, MSG_KEYS_NOT_FOUND, 'Failed to list empty keyring')
        # Import public keyring
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(PUBRING_1)])
        self.assertEqual(ret, 0, 'Public keyring import failed')
        # Try to remove by uid substring, should match multiple keys and refuse to remove
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', 'uid0'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'Ambiguous input: too many keys found for \'uid0\'\.', 'Unexpected result')
        # Remove keys by uids
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', 'key0-uid0', 'key1-uid1'])
        self.assertEqual(ret, 0, 'Failed to remove keys')
        # Check that keyring is empty
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(out, MSG_KEYS_NOT_FOUND, 'Failed to remove keys')

    def test_additional_subkeys_default(self):
        '''
        Generate default key (primary + sub) then add more subkeys.
        '''
        # Open pipe for password
        pipe = pswd_pipe(PASSWORD)
        # Run key generation
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', str(pipe),
                                    '--userid', 'primary_for_many_subs@rnp', '--generate-key'])
        os.close(pipe)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Edit generated key, generate & add one more subkey with default parameters
        pipe = pswd_pipe(PASSWORD)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', str(pipe),
                                    '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertEqual(ret, 0, 'Failed to add new subkey')
        # list keys, check result
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, RE_MULTIPLE_SUBKEY_3, KEY_LIST_WRONG)
        clear_keyrings()

    def test_edit_key_add_subkey_v6(self):
        '''
        Generate v6 key (primary + initial subkey) via the expert mode, then
        add one more subkey through the --edit-key --add-subkey flow.
        RFC 9580, 10.1.1: every subkey of a v6 primary key must be a v6 subkey.
        '''
        if not RNP_CRYPTO_REFRESH:
            self.skipTest('No crypto-refresh support')
        clear_keyrings()
        # Generate v6 primary with the initial subkey
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                    '--userid', 'v6_add_subkey@rnp', '--expert', '--generate-key'],
                             '23\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Add another subkey with default parameters
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                    '--edit-key', '--add-subkey', 'v6_add_subkey@rnp'])
        self.assertEqual(ret, 0, 'Failed to add new subkey')
        # Both secret subkeys must be v6 packets
        params = ['--homedir', RNPDIR, '--list-packets', os.path.join(RNPDIR, SECRING)]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'Failed to list packets')
        versions = re.findall(r'Secret subkey packet\n\s*version: (\d+)', out)
        self.assertEqual(versions, ['6', '6'], 'Subkeys of a v6 primary must be v6')
        clear_keyrings()

    def test_expert_mode_no_endless_loop(self):
        TOO_MANY = r'(?s)Too many attempts. Aborting.'
        UID = 'noendlessloop@rnp'
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', UID, '--expert', '--generate-key'],
                               '\n\n\n\n\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, TOO_MANY)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', UID, '--expert', '--generate-key'],
                               '1\n1\n1\n1\n1\n1\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, TOO_MANY)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', UID, '--expert', '--generate-key'],
                               '16\n1\n1\n1\n1\n1\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, TOO_MANY)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', UID, '--expert', '--generate-key'],
                               '17\n1\n1\n1\n1\n1\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, TOO_MANY)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', UID, '--expert', '--generate-key'],
                               '19\n\n\n\n\n\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, TOO_MANY)

        clear_keyrings()

    def test_additional_subkeys_invalid_parameters(self):
        # Run primary key generation
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                    '--userid', 'primary_for_many_subs@rnp', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Attempt to generate subkey for non-existing key
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                      '--edit-key', '--add-subkey', 'unknown'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'Secret keys matching \'unknown\' not found.')
        # Attempt to generate subkey using the invalid password
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', 'wrong',
                                      '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)Failed to unlock primary key.*Subkey generation failed')
        # Attempt to generate subkey using the invalid password, asked via tty
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--edit-key',
                                      '--add-subkey', 'primary_for_many_subs@rnp'], 'password2\n')
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)Failed to unlock primary key.*Subkey generation failed')
        # Attempt to generate ECDH subkey with invalid curve
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD, '--edit-key', '--add-subkey',
                                        'primary_for_many_subs@rnp', '--expert'],
                                 '\n\n0\n101\n18\n-10\n0\n0\n0\n0\n0\n0\n0\n0\n0\n0\n0\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, r'(?s)Too many attempts. Aborting.')
        self.assertRegex(err, r'(?s)Subkey generation setup failed')
        # Attempt to generate ECDSA subkey with invalid curve
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD, '--edit-key', '--add-subkey',
                                        'primary_for_many_subs@rnp', '--expert'],
                                 '19\n-10\n0\n0\n0\n0\n0\n0\n0\n0\n0\n0\n0\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, r'(?s)Too many attempts. Aborting.')
        self.assertRegex(err, r'(?s)Subkey generation setup failed')
        # Pass invalid numbits
        ret, _, err = run_proc(RNPK, ['--numbits', 'wrong', '--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', 'wrong', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong bits value: wrong.*')
        # Too small
        ret, _, err = run_proc(RNPK, ['--numbits', '768', '--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', '768', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong bits value: 768.*')
        # ElGamal too large and wrong numbits
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', 'wrong', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp',
                                        '--expert'], '16\n2048zzz\n99999999999999999999999999\n2048\n')
        self.assertRegex(err, r'(?s)Unexpected end of line.*Number out of range.*')
        self.assertEqual(ret, 1)
        # Wrong hash algorithm
        ret, _, err = run_proc(RNPK, ['--hash', 'BAD_HASH', '--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', 'bad_hash', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Unsupported hash algorithm: BAD_HASH.*')
        # Wrong S2K iterations
        ret, _, err = run_proc(RNPK, ['--s2k-iterations', 'WRONG_ITER', '--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', 'wrong_iter', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Wrong iterations value: WRONG_ITER.*')
        # Wrong S2K msec
        ret, _, err = run_proc(RNPK, ['--s2k-msec', 'WRONG_MSEC', '--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', 'wrong_msec', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Invalid s2k msec value: WRONG_MSEC.*')
        # Wrong cipher
        ret, _, err = run_proc(RNPK, ['--cipher', 'WRONG_AES', '--homedir', RNPDIR, '--password', PASSWORD,
                                      '--userid', 'wrong_aes', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Unsupported encryption algorithm: WRONG_AES.*Failed to process argument --cipher.*')
        # Ambiguous primary key
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                    '--userid', 'primary_for_many_subs2@rnp', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', PASSWORD,
                                      '--edit-key', '--add-subkey', 'primary_for_many'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'Ambiguous input: too many keys found for \'primary_for_many\'')

        clear_keyrings()

    def test_additional_subkeys_expert_mode(self):
        # Run primary key generation
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=',
                                    '--userid', 'primary_for_many_subs@rnp', '--generate-key'])
        # RSA subkey
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp',
                                      '--expert'], '\n\n0\n101\n1\n1023\n4097\n3072\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # ElGamal subkey
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp',
                                      '--expert'], '\n\n0\n101\n16\n1023\n4097\n1025\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # DSA subkey
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp',
                                      '--expert'], '\n\n0\n101\n17\n1023\n3073\n1025\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # ECDH subkey
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp',
                                      '--expert'], '\n\n0\n101\n18\n0\n8\n1\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # ECDSA subkey
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp',
                                      '--expert'], '\n\n0\n101\n19\n0\n8\n1\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # EDDSA subkey
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp',
                                      '--expert'], '\n\n0\n101\n22\n')
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # list keys, check result
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, RE_MULTIPLE_SUBKEY_8, KEY_LIST_WRONG)

        clear_keyrings()

    def test_additional_subkeys_reuse_password(self):
        pipe = pswd_pipe('primarypassword')
        # Primary key with password
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', str(pipe),
                                    '--userid', 'primary_for_many_subs@rnp', '--generate-key'])
        os.close(pipe)
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Provide password to add subkey, reuse password for subkey, say "yes"
        stdinstr = 'primarypassword\ny\n'
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'],
                               stdinstr)
        self.assertEqual(ret, 0, 'Failed to add new subkey')
        self.assertRegex(out, r'Would you like to use the same password to protect subkey')
        # Do not reuse same password for subkey, say "no"
        stdinstr = 'primarypassword\nN\nsubkeypassword\nsubkeypassword\n'
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--edit-key', '--add-subkey', 'primary_for_many_subs@rnp'],
                             stdinstr)
        self.assertEqual(ret, 0)
        # Primary key with empty password
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=',
                                    '--userid', 'primary_with_empty_password@rnp', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Set empty password for generated subkey
        stdinstr = '\n\ny\n'
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--edit-key', '--add-subkey', 'primary_with_empty_password@rnp'],
                             stdinstr)
        self.assertEqual(ret, 0)
        # Set password for generated subkey
        stdinstr = 'subkeypassword\nsubkeypassword\n'
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--edit-key', '--add-subkey', 'primary_with_empty_password@rnp'],
                             stdinstr)
        self.assertEqual(ret, 0)
        clear_keyrings()

    def test_edit_key_single_option(self):
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_25519_NOTWEAK_SEC)])
        self.assertEqual(ret, 0)
        # Try to pass multiple  --edit-key sub-options at once
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--check-cv25519-bits', '--fix-cv25519-bits',
                                      '--add-subkey', '--set-expire', '0', '3176fc1486aa2528'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Only one key edit option can be executed at a time..*$')
        clear_keyrings()

    def test_set_expire(self):
        kpath = os.path.join(RNPDIR, PUBRING)
        # Primary key with empty password
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=',
                                    '--userid', 'primary_with_empty_password@rnp', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED)

        # Wrong expiration argument
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '-1', 'primary_with_empty_password@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'Failed to set key expiration.')

        ret, out, _ = run_proc(RNP, ['--list-packets', kpath])
        self.assertEqual(ret, 0)
        matches = re.findall(r'(key expiration time: 63072000 seconds \(730 days\))', out)
        self.assertEqual(len(matches), 2)

        # Non-existing key argument
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '0', 'wrongkey'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'Secret keys matching \'wrongkey\' not found.')

        # Remove expiration date
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '0', 'primary_with_empty_password@rnp'])
        self.assertEqual(ret, 0)
        self.assertNotRegex(out, r'(?s)^.*\[EXPIRES .*', 'Failed to remove expiration!')

        ret, out, _ = run_proc(RNP, ['--list-packets', kpath])
        self.assertEqual(ret, 0)
        matches = re.findall(r'(key expiration time: 63072000 seconds \(730 days\))', out)
        self.assertEqual(len(matches), 1)

        # Expires in 60 seconds
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '60', 'primary_with_empty_password@rnp'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*\[EXPIRE[SD] .*')

        ret, out, _ = run_proc(RNP, ['--list-packets', kpath])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*key expiration time: 60 seconds \(0 days\).*')

        # Expires in 10 hours
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '10h', 'primary_with_empty_password@rnp'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*\[EXPIRES .*')
        ret, out, _ = run_proc(RNP, ['--list-packets', kpath])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*key expiration time: 36000 seconds \(0 days\).*')

        # Expires in 10 months
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '10m', 'primary_with_empty_password@rnp'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*\[EXPIRES .*')
        ret, out, _ = run_proc(RNP, ['--list-packets', kpath])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*key expiration time: 26784000 seconds \(310 days\).*')

        # Expires in 10 years
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '10y', 'primary_with_empty_password@rnp'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*\[EXPIRES .*')
        ret, out, _ = run_proc(RNP, ['--list-packets', kpath])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*key expiration time: 315360000 seconds \(3650 days\).*')

        # Additional primary for ambiguous key uid
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=',
                                    '--userid', 'primary2@rnp', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-expire', '0', 'primary'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'Ambiguous input: too many keys found for \'primary\'')

        clear_keyrings()

    def test_edit_key_revoker(self):
        clear_keyrings()
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password=',
                                      '--userid', 'revoker_target@rnp', '--generate-key'])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password=',
                                      '--userid', 'revoker_key@rnp', '--generate-key'])
        self.assertEqual(ret, 0, err)
        # Missing revoker key
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-revoker',
                                      'nonexistent', 'revoker_target@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r"Key matching 'nonexistent' not found\.")
        # Missing target key
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-revoker',
                                      'revoker_key@rnp', 'nonexistent'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r"Secret keys matching 'nonexistent' not found\.")
        # Only one edit option may be given at a time
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-revoker',
                                      'revoker_key@rnp', '--clear-revoker', 'revoker_target@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'Only one key edit option can be executed at a time\.')
        # Set designated revoker
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--set-revoker',
                                        'revoker_key@rnp', 'revoker_target@rnp'])
        self.assertEqual(ret, 0, err)
        pubring = os.path.join(RNPDIR, PUBRING)
        ret, out, err = run_proc(RNP, ['--list-packets', pubring])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'(?s)^.*revocation key.*class.*128.*$')
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys',
                                        'revoker_target@rnp'])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'(?s)^.*revoker\s+([0-9a-f]{4} ){9}[0-9a-f]{4}.*$')
        # Clear designated revokers
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--clear-revoker',
                                        'revoker_target@rnp'])
        self.assertEqual(ret, 0, err)
        self.assertNotRegex(out, r'(?s)^.*revoker\s+[0-9a-f]{40}.*$')
        ret, out, err = run_proc(RNP, ['--list-packets', pubring])
        self.assertEqual(ret, 0, err)
        self.assertNotRegex(out, r'(?s)^.*revocation key.*class.*128.*$')
        # Missing target for clearing
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--clear-revoker',
                                      'nonexistent'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r"Secret keys matching 'nonexistent' not found\.")
        clear_keyrings()

    def test_edit_key_add_photo(self):
        clear_keyrings()
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password=',
                                    '--userid', 'photo_test@rnp', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED)
        # Key has no photo yet
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--showphoto', 'photo_test@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r"Key 'photo_test@rnp' does not have a photo ID\.")
        # Missing photo file
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key',
                                      '--add-photo', os.path.join(WORKDIR, 'does-not-exist.jpg'),
                                      'photo_test@rnp'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'Failed to open photo file')
        # Add a JPEG photo
        photo = (b'\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00'
                 b'\n\xff\xd9')
        photo_in, photo_out = reg_workfiles('photo-add', '.jpg', '.out.jpg')
        with open(photo_in, 'wb') as f:
            f.write(photo)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password=', '--edit-key',
                                        '--add-photo', photo_in, 'photo_test@rnp'])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'uid\s+\(photo\)')
        # Listing shows the photo
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys', 'photo_test@rnp'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, r'uid\s+\(photo\)')
        # Extract it with --showphoto
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--showphoto', '--output', photo_out,
                                      '--overwrite', 'photo_test@rnp'])
        self.assertEqual(ret, 0, err)
        with open(photo_out, 'rb') as f:
            self.assertEqual(f.read(), photo)
        # Extract to stdout byte-for-byte in binary mode (the image contains
        # 0x0A, which must not be translated to CRLF on Windows)
        import subprocess
        proc = subprocess.run([RNPK, '--homedir', RNPDIR, '--showphoto', 'photo_test@rnp'],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode(CONSOLE_ENCODING))
        self.assertEqual(proc.stdout, photo)
        # Export and reimport the key with the photo
        ret, exported, err = run_proc(RNPK, ['--homedir', RNPDIR, '--export-key',
                                             'photo_test@rnp'])
        self.assertEqual(ret, 0, err)
        clear_keyrings()
        export_file, reimport_out = reg_workfiles('photo-export', '.asc', '.jpg')
        with open(export_file, 'w') as f:
            f.write(exported)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', export_file])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--showphoto', '--output',
                                      reimport_out, '--overwrite', 'photo_test@rnp'])
        self.assertEqual(ret, 0, err)
        with open(reimport_out, 'rb') as f:
            self.assertEqual(f.read(), photo)
        # Extract the photo from a key carrying one in a fixture
        clear_keyrings()
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import',
                                    data_path('test_stream_key_load/ecc-25519-photo-pub.asc')])
        self.assertEqual(ret, 0)
        fixture_out, = reg_workfiles('photo-fixture', '.jpg')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--showphoto', '--output', fixture_out,
                                      '--overwrite', 'cc786278981b0728'])
        self.assertEqual(ret, 0, err)
        with open(fixture_out, 'rb') as f:
            data = f.read()
        self.assertEqual(len(data), 1503)
        self.assertEqual(data[:3], b'\xff\xd8\xff')
        clear_keyrings()


class Misc(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        rnp_genkey_rsa(KEY_ENCRYPT)
        rnp_genkey_rsa(KEY_SIGN_GPG)
        gpg_import_pubring()
        gpg_import_secring()

    @classmethod
    def tearDownClass(cls):
        clear_keyrings()

    def setUp(self):
        os.mkdir(RNPDIR2, 0o700)
        self.home = os.environ['HOME']

    def tearDown(self):
        os.environ['HOME'] = self.home
        clear_workfiles()
        shutil.rmtree(RNPDIR2, ignore_errors=True)

    def test_encryption_unicode(self):
        if sys.version_info >= (3,):
            filename = UNICODE_SEQUENCE_1
        else:
            filename = UNICODE_SEQUENCE_1.encode(CONSOLE_ENCODING)

        src, dst, dec = reg_workfiles(filename, '.txt', '.rnp', '.dec')
        # Generate random file of required size
        random_text(src, 128000)

        rnp_encrypt_file_ex(src, dst, [KEY_ENCRYPT])
        rnp_decrypt_file(dst, dec)
        compare_files(src, dec, RNP_DATA_DIFFERS)

        remove_files(src, dst, dec)

    def test_encryption_no_mdc(self):
        src, dst, dec = reg_workfiles('cleartext', '.txt', '.gpg', '.rnp')
        # Generate random file of required size
        random_text(src, 64000)
        # Encrypt cleartext file with GPG
        params = ['--homedir', GPGHOME, '-c', '-z', '0', '--disable-mdc', '--s2k-count',
                  '65536', '--batch',
                  GPG_LOOPBACK,
                  '--passphrase', PASSWORD, '--output',
                  path_for_gpg(dst), path_for_gpg(src)]
        ret, _, _ = run_proc(GPG, params)
        self.assertEqual(ret, 0, 'gpg symmetric encryption failed')
        # Note: modern GnuPG ignores --disable-mdc and still produces SEIPD, so this must work
        rnp_decrypt_file(dst, dec)
        compare_files(src, dec, RNP_DATA_DIFFERS)
        remove_files(src, dst, dec)

    def test_decryption_unprotected_sed(self):
        # Symmetrically Encrypted Data packet (tag 9) must be refused by default (#2136)
        dec = os.path.join(WORKDIR, 'no-mdc.dec')
        params = ['--homedir', data_path(KEYRING_DIR_1), '--password', 'password', '--decrypt',
                  data_path('test_messages/message.txt.enc-no-mdc'), '--output', dec]
        ret, _, err = run_proc(RNP, params)
        self.assertNotEqual(ret, 0, 'unprotected data was decrypted')
        self.assertRegex(err, r'(?s)^.*Refusing to decrypt Symmetrically Encrypted Data packet.*')
        self.assertFalse(os.path.exists(dec), 'output file was created for refused decryption')
        remove_files(dec)
        # Explicitly allowed: decrypted with warning
        ret, _, err = run_proc(RNP, params + ['--allow-unprotected'])
        self.assertEqual(ret, 0, 'rnp decryption failed')
        self.assertRegex(err, r'(?s)^.*Warning: message was not integrity protected.*')
        compare_files(data_path('test_messages/message.txt'), dec, RNP_DATA_DIFFERS)
        remove_files(dec)

    def test_failed_output_removed(self):
        # A failed operation must not leave its output file behind (issue #573)
        src, enc, dec = reg_workfiles('cleartext', '.txt', EXT_PGP, '.dec')
        random_text(src, 4096)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '-c', src, '--password', PASSWORD,
                                     '--output', enc])
        self.assertEqual(ret, 0, 'symmetric encryption failed: ' + err)
        with open(enc, 'r+b') as f:
            f.seek(-1, os.SEEK_END)
            b = f.read(1)
            f.seek(-1, os.SEEK_END)
            f.write(bytes(bytearray([ord(b) ^ 0xFF])))
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--decrypt',
                                     enc, '--output', dec])
        self.assertNotEqual(ret, 0, 'decryption of tampered data must fail')
        self.assertFalse(os.path.exists(dec), 'failed operation left output file behind')
        leftovers = [name for name in os.listdir(WORKDIR)
                     if name.startswith(os.path.basename(dec) + '.rnp-tmp.')]
        self.assertFalse(leftovers, 'temporary output file left behind: ' + str(leftovers))
        remove_files(src, enc, dec)

    def test_encryption_s2k(self):
        src, dst, dec = reg_workfiles('cleartext', '.txt', '.gpg', '.rnp')
        random_text(src, 1000)

        ciphers = rnp_supported_ciphers(False)
        hashes = ['SHA1', 'RIPEMD160', 'SHA256', 'SHA384', 'SHA512', 'SHA224']
        s2kmodes = [0, 1, 3]

        if not RNP_RIPEMD160:
            hashes.remove('RIPEMD160')

        def rnp_encryption_s2k_gpg(cipher, hash_alg, s2k=None, iterations=None):
            params = ['--homedir', GPGHOME, '-c', '--s2k-cipher-algo', cipher,
                      '--s2k-digest-algo', hash_alg, '--batch',
                      GPG_LOOPBACK,
                      '--passphrase', PASSWORD,
                      '--output', dst, src]

            if s2k is not None:
                params.insert(7, '--s2k-mode')
                params.insert(8, str(s2k))

                if iterations is not None:
                    params.insert(9, '--s2k-count')
                    params.insert(10, str(iterations))

            if GPG_NO_OLD:
                params.insert(3, '--allow-old-cipher-algos')

            ret, _, _ = run_proc(GPG, params)
            self.assertEqual(ret, 0, 'gpg symmetric encryption failed')
            rnp_decrypt_file(dst, dec)
            compare_files(src, dec, RNP_DATA_DIFFERS)
            remove_files(dst, dec)

        for i in range(0, 20):
            rnp_encryption_s2k_gpg(ciphers[i % len(ciphers)], hashes[
                i % len(hashes)], s2kmodes[i % len(s2kmodes)])

    def test_armor(self):
        src_beg, dst_beg, dst_mid, dst_fin = reg_workfiles('beg', '.src', '.dst',
                                                           '.mid.dst', '.fin.dst')
        armor_types = [('msg', 'MESSAGE'), ('pubkey', 'PUBLIC KEY BLOCK'),
                       ('seckey', 'PRIVATE KEY BLOCK'), ('sign', 'SIGNATURE')]

        random_text(src_beg, 1000)
        # Wrong armor type
        ret, _, err = run_proc(RNP, ['--enarmor=wrong', src_beg, '--output', dst_beg])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Wrong enarmor argument: wrong.*$')

        # Default armor type
        ret, _, _ = run_proc(RNP, ['--enarmor', src_beg, '--output', dst_beg])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Wrong enarmor argument: wrong.*$')
        txt = file_text(dst_beg).strip('\r\n')
        self.assertTrue(txt.startswith('-----BEGIN PGP MESSAGE-----'), 'wrong armor header')
        self.assertTrue(txt.endswith('-----END PGP MESSAGE-----'), 'wrong armor trailer')
        remove_files(dst_beg)

        for data_type, header in armor_types:
            prefix = '-----BEGIN PGP ' + header + '-----'
            suffix = '-----END PGP ' + header + '-----'

            ret, _, _ = run_proc(RNP, ['--enarmor=' + data_type, src_beg, '--output', dst_beg])
            self.assertEqual(ret, 0)
            txt = file_text(dst_beg).strip('\r\n')

            self.assertTrue(txt.startswith(prefix), 'wrong armor header')
            self.assertTrue(txt.endswith(suffix), 'wrong armor trailer')

            ret, _, _ = run_proc(RNP, ['--dearmor', dst_beg, '--output', dst_mid])
            self.assertEqual(ret, 0)
            ret, _, _ = run_proc(RNP, ['--enarmor=' + data_type, dst_mid, '--output', dst_fin])
            self.assertEqual(ret, 0)

            compare_files(dst_beg, dst_fin, "RNP armor/dearmor test failed")
            compare_files(src_beg, dst_mid, "RNP armor/dearmor test failed")
            remove_files(dst_beg, dst_mid, dst_fin)

        # 3-byte last chunk with missing crc
        msg = '-----BEGIN PGP MESSAGE-----\n\nMTIzNDU2Nzg5\n-----END PGP MESSAGE-----\n'
        ret, out, err = run_proc(RNP, ['--dearmor'], msg)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*123456789.*')
        self.assertRegex(err, r'(?s)^.*Warning: missing or malformed CRC line.*')
        # No invalid CRC message
        R_CRC = r'(?s)^.*Warning: CRC mismatch.*$'
        dec = 'decoded.pgp'
        ret, _, err = run_proc(RNP, ['--dearmor', data_path('test_stream_key_load/ecc-25519-pub.asc'), '--output', dec])
        remove_files(dec)
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, R_CRC)
        # Invalid CRC message
        ret, _, err = run_proc(RNP, ['--dearmor', data_path('test_stream_armor/ecc-25519-pub-bad-crc.asc'), '--output', dec])
        remove_files(dec)
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_CRC)
        # 1-byte message
        ret, out, _ = run_proc(RNP, ['--enarmor'], '1')
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*BEGIN PGP MESSAGE.*MQ==.*=LrpI.*')
        ret, out, _ = run_proc(RNP, ['--dearmor'], out)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*1.*')
        # Charset and other headers
        ret, _, err = run_proc(RNP, ['--dearmor', data_path('test_stream_armor/misc_headers.asc'), '--output', dec], out)
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*unknown header \'Unknown: Unknown\'.*')
        remove_files(dec)

    def test_rnpkeys_lists(self):
        KEYRING_2 = data_path(KEYRING_DIR_2)
        KEYRING_3 = data_path(KEYRING_DIR_3)
        KEYRING_5 = data_path('keyrings/5')
        path = data_path('test_cli_rnpkeys') + os.sep

        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_2, '--list-keys=gpg'])
        compare_file(path + 'keyring_2_list_keys', out, 'keyring 2 key listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_2, '--list-keys=gpg', '--with-sigs'])
        compare_file(path + 'keyring_2_list_sigs', out, 'keyring 2 sig listing failed')

        # keyring 3 keeps the secret keys in the G10 format
        if RNP_G10:
            _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_3, '--list-keys=gpg'])
            compare_file_any(allow_y2k38_on_32bit(path + 'keyring_3_list_keys'), out, 'keyring 3 key listing failed')
            _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_3, '--list-keys=gpg', '--with-sigs'])
            compare_file_any(allow_y2k38_on_32bit(path + 'keyring_3_list_sigs'), out, 'keyring 3 sig listing failed')

        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_5, '--list-keys=gpg'])
        compare_file(path + 'keyring_5_list_keys', out, 'keyring 5 key listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_5, '--list-keys=gpg', '--with-sigs'])
        compare_file(path + 'keyring_5_list_sigs', out, 'keyring 5 sig listing failed')

        # Below are disabled until we have some kind of sorting which doesn't depend on
        # readdir order
        # _, out, _ = run_proc(RNPK, ['--homedir', data_path(SECRING_G10),
        #                            '-l', '--secret'])
        # compare_file(path + 'test_stream_key_load_keys_sec', out,
        #             'g10 sec keyring key listing failed')
        # _, out, _ = run_proc(RNPK, ['--homedir', data_path(SECRING_G10),
        #                            '-l', '--secret', '--with-sigs'])
        # compare_file(path + 'test_stream_key_load_sigs_sec', out,
        #             'g10 sec keyring sig listing failed')

    def test_rnpkeys_lists_bp(self):
        if not RNP_G10:
            self.skipTest("No G10 key store support")
        path = data_path('test_cli_rnpkeys') + os.sep
        _, out, _ = run_proc(RNPK, ['--homedir', data_path(SECRING_G10), '--list-keys=gpg'])
        if RNP_BRAINPOOL:
            self.assertEqual(file_text(path + 'test_stream_key_load_keys'), out, 'g10 keyring key listing failed')
        else:
            self.assertEqual(file_text(path + 'test_stream_key_load_keys_no_bp'), out, 'g10 keyring key listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', data_path(SECRING_G10), '--list-keys=gpg', '--with-sigs'])
        if RNP_BRAINPOOL:
            self.assertEqual(file_text(path + 'test_stream_key_load_sigs'), out, 'g10 keyring sig listing failed')
        else:
            self.assertEqual(file_text(path + 'test_stream_key_load_sigs_no_bp'), out, 'g10 keyring sig listing failed')

    def test_rnpkeys_lists_cast5(self):
        if not RNP_CAST5:
            self.skipTest("No CAST5 support")

        KEYRING_1 = data_path(KEYRING_DIR_1)
        path = data_path('test_cli_rnpkeys') + os.sep

        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys=gpg'])
        compare_file_any(allow_y2k38_on_32bit(path + 'keyring_1_list_keys'), out, 'keyring 1 key listing failed')
        _, out, _ = run_proc(RNPK, ['--home', KEYRING_1, '--list-keys=gpg', '--with-sigs'])
        compare_file_any(allow_y2k38_on_32bit(path + 'keyring_1_list_sigs'), out, 'keyring 1 sig listing failed')
        _, out, _ = run_proc(RNPK, ['--home', KEYRING_1, '--list-keys=gpg', '--secret'])
        compare_file_any(allow_y2k38_on_32bit(path + 'keyring_1_list_keys_sec'), out, 'keyring 1 sec key listing failed')
        _, out, _ = run_proc(RNPK, ['--home', KEYRING_1, '--list-keys=gpg',
                                    '--secret', '--with-sigs'])
        compare_file_any(allow_y2k38_on_32bit(path + 'keyring_1_list_sigs_sec'), out, 'keyring 1 sec sig listing failed')

        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys=gpg', '2fcadf05ffa501bb'])
        compare_file_any(allow_y2k38_on_32bit(path + 'getkey_2fcadf05ffa501bb'), out, 'list key 2fcadf05ffa501bb failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys=gpg',
                                    '--with-sigs', '2fcadf05ffa501bb'])
        compare_file_any(allow_y2k38_on_32bit(path + 'getkey_2fcadf05ffa501bb_sig'), out, 'list sig 2fcadf05ffa501bb failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys=gpg',
                                    '--secret', '2fcadf05ffa501bb'])
        compare_file_any(allow_y2k38_on_32bit(path + 'getkey_2fcadf05ffa501bb_sec'), out, 'list sec 2fcadf05ffa501bb failed')

        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys=gpg', '00000000'])
        compare_file(path + 'getkey_00000000', out, 'list key 00000000 failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys=gpg', 'zzzzzzzz'])
        compare_file(path + 'getkey_zzzzzzzz', out, 'list key zzzzzzzz failed')

        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys=gpg', '--userid', '2fcadf05ffa501bb'])
        compare_file_any(allow_y2k38_on_32bit(path + 'getkey_2fcadf05ffa501bb'), out, 'list key 2fcadf05ffa501bb failed')

    def test_rnpkeys_lists_pretty(self):
        KEYRING_1 = data_path(KEYRING_DIR_1)
        KEYRING_2 = data_path(KEYRING_DIR_2)
        KEYRING_5 = data_path(KEYRING_DIR_5)
        path = data_path('test_cli_rnpkeys') + os.sep

        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_2, '--list-keys'])
        compare_file(path + 'keyring_2_list_keys_pretty', out, 'keyring 2 pretty listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_2, '--list-keys', '--with-sigs'])
        compare_file(path + 'keyring_2_list_sigs_pretty', out, 'keyring 2 pretty sig listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_5, '--list-keys'])
        compare_file(path + 'keyring_5_list_keys_pretty', out, 'keyring 5 pretty listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys'])
        compare_file_any(allow_y2k38_on_32bit(path + 'keyring_1_list_keys_pretty'), out, 'keyring 1 pretty listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys', '--secret'])
        compare_file_any(allow_y2k38_on_32bit(path + 'keyring_1_list_keys_sec_pretty'), out, 'keyring 1 pretty secret listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys', '--with-sigs'])
        compare_file_any(allow_y2k38_on_32bit(path + 'keyring_1_list_sigs_pretty'), out, 'keyring 1 pretty sig listing failed')
        _, out, _ = run_proc(RNPK, ['--homedir', KEYRING_1, '--list-keys', '2fcadf05ffa501bb'])
        compare_file_any(allow_y2k38_on_32bit(path + 'getkey_2fcadf05ffa501bb_pretty'), out, 'pretty key listing filter failed')

    def test_rnpkeys_list_invalid_keys(self):
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_forged_keys/eddsa-2012-md5-pub.pgp')])
        self.assertEqual(ret, 0)
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR2, '--list-keys', '--with-sigs'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)2 keys found.*pub.*\[INVALID\].*8801 eafb d906 bd21.*expired-md5-key-sig.*\[INVALID\].*sig.*\[unknown\] \[invalid\]')
        self.assertRegex(err, r'(?s)Insecure hash algorithm 1, marking signature as invalid')

    def test_rnpkeys_g10_list_order(self):
        if not RNP_G10:
            self.skipTest("No G10 key store support")
        ret, out, _ = run_proc(RNPK, ['--homedir', data_path(SECRING_G10), '--list-keys=gpg'])
        self.assertEqual(ret, 0)
        if RNP_BRAINPOOL:
            self.assertEqual(file_text(data_path('test_cli_rnpkeys/g10_list_keys')), out, 'g10 key listing failed')
        else:
            self.assertEqual(file_text(data_path('test_cli_rnpkeys/g10_list_keys_no_bp')), out, 'g10 key listing failed')
        ret, out, _ = run_proc(RNPK, ['--homedir', data_path(SECRING_G10), '--secret', '--list-keys=gpg'])
        self.assertEqual(ret, 0)
        if RNP_BRAINPOOL:
            self.assertEqual(file_text(data_path('test_cli_rnpkeys/g10_list_keys_sec')), out, 'g10 secret key listing failed')
        else:
            self.assertEqual(file_text(data_path('test_cli_rnpkeys/g10_list_keys_sec_no_bp')), out, 'g10 secret key listing failed')

    def test_rnpkeys_list_from_keyfile(self):
        KEYRING_2 = data_path(KEYRING_DIR_2)
        ret, out, err = run_proc(RNPK, ['--homedir', KEYRING_2, '--list-keys', '--keyfile', data_path(KEY_ALICE_PUB)])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'1 key found.*')
        self.assertRegex(out, r'(?s)^.*73ed cc91 19af c8e2 dbbd cde5 0451 4096 69ff de3c.*Alice')
        self.assertNotRegex(out, r'(?s)^.*c80a a54a a5c6 ac73 a373 6871 34ab e4bd')
        ret, out, err = run_proc(RNPK, ['--homedir', KEYRING_2, '--list-keys', '--keyfile', 'wrongkeyfile'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*fatal: failed to load key\(s\) from the file')

    def test_rnpkeys_g10_def_key(self):
        RE_SIG = r'(?s)^.*' \
            r'Good signature made .*' \
            r'using (.*) key (.*)' \
            r'pub .*' \
            r'b54fdebbb673423a5d0aa54423674f21b2441527.*' \
            r'uid\s+(ecc-p256)\s*' \
            r'Signature\(s\) verified successfully.*$'

        if not RNP_G10:
            self.skipTest("No G10 key store support")
        src, dst = reg_workfiles('cleartext', '.txt', '.rnp')
        random_text(src, 1000)
        # Sign file with rnp using the default g10 key
        params = ['--homedir', data_path('test_cli_g10_defkey/g10'),
                  '--password', PASSWORD, '--output', dst, '-s', src]
        ret, _, err = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'rnp signing failed')
        # Verify signed file
        params = ['--homedir', data_path('test_cli_g10_defkey/g10'), '-v', dst]
        ret, _, err = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'verification failed')
        self.assertRegex(err, RE_SIG, 'wrong rnp g10 verification output')

    def test_large_packet(self):
        # Verifying large packet file with GnuPG
        kpath = path_for_gpg(data_path(PUBRING_5))
        dpath = path_for_gpg(data_path('test_large_packet/4g.bzip2.gpg'))
        ret, _, _ = run_proc(GPG, ['--homedir', GPGHOME, '--no-default-keyring', '--keyring', kpath, '--verify', dpath])
        self.assertEqual(ret, 0, 'large packet verification failed')

    def test_partial_length_signature(self):
        # Verifying partial length signature with GnuPG
        kpath = path_for_gpg(data_path(PUBRING_5))
        mpath = path_for_gpg(data_path('test_partial_length/message.txt.partial-signed'))
        ret, _, _ = run_proc(GPG, ['--homedir', GPGHOME, '--no-default-keyring', '--keyring', kpath, '--verify', mpath])
        self.assertNotEqual(ret, 0, 'partial length signature packet should result in failure but did not')

    def test_partial_length_public_key(self):
        # Reading keyring that has a public key packet with partial length using GnuPG
        kpath = data_path('test_partial_length/pubring.gpg.partial')
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, '--no-default-keyring', '--keyring', kpath, '--list-keys'])
        self.assertEqual(out, '', 'some listing emitted when reviewing partial-length public key packet')

    def test_partial_length_zero_last_chunk(self):
        # Verifying message in partial packets having 0-size last chunk with GnuPG
        kpath = path_for_gpg(data_path(PUBRING_5))
        mpath = path_for_gpg(data_path('test_partial_length/message.txt.partial-zero-last'))
        ret, _, _ = run_proc(GPG, ['--homedir', GPGHOME, '--no-default-keyring', '--keyring', kpath, '--verify', mpath])
        self.assertEqual(ret, 0, 'message in partial packets having 0-size last chunk verification failed')

    def test_partial_length_largest(self):
        # Verifying message having largest possible partial packet with GnuPG
        kpath = path_for_gpg(data_path(PUBRING_5))
        mpath = path_for_gpg(data_path('test_partial_length/message.txt.partial-1g'))
        ret, _, _ = run_proc(GPG, ['--homedir', GPGHOME, '--no-default-keyring', '--keyring', kpath, '--verify', mpath])
        self.assertEqual(ret, 0, 'message having largest possible partial packet verification failed')

    def test_rnp_single_export(self):
        # Import key with subkeys, then export it, test that it is exported once.
        # See issue #1153
        clear_keyrings()
        # Import Alice's secret key and subkey
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_SEC)])
        self.assertEqual(ret, 0, 'Alice secret key import failed')
        # Export key
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export', 'Alice'])
        self.assertEqual(ret, 0, 'key export failed')
        pubpath = os.path.join(RNPDIR, 'Alice-export-test.asc')
        with open(pubpath, 'w+') as f:
            f.write(out)
        # List exported key packets
        params = ['--list-packets', pubpath]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_single_export_subkeys/list_key_export_single.txt'), out,
                        'exported packets mismatch')

    def test_rnp_permissive_key_import(self):
        # Import keys while skipping bad packets, see #1160
        clear_keyrings()
        # Try to import  without --permissive option, should fail.
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_key_edge_cases/pubring-malf-cert.pgp')])
        self.assertNotEqual(ret, 0, 'Imported bad packets without --permissive option set!')
        # Import with --permissive
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', '--permissive', data_path('test_key_edge_cases/pubring-malf-cert.pgp')])
        self.assertEqual(ret, 0, 'Failed to import keys with --permissive option')

        # List imported keys and sigs
        # The malformed signature is preserved by the permissive import, so reading the
        # keyring back requires the permissive flag as well.
        params = ['--homedir', RNPDIR, '--permissive', '--list-keys=gpg', '--with-sigs']
        ret, out, _ = run_proc(RNPK, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_any(allow_y2k38_on_32bit(data_path('test_cli_rnpkeys/pubring-malf-cert-permissive-import.txt')),
                         out, 'listing mismatch')

    def test_rnp_autocrypt_key_import(self):
        R_25519 = r'(?s)^.*pub.*255/EdDSA.*21fc68274aae3b5de39a4277cc786278981b0728.*$'
        R_256K1 = r'(?s)^.*pub.*3ea5bb6f9692c1a0.*7635401f90d3e533.*$'
        # Import misc configurations of base64-encoded autocrypt keys
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_key_load/ecc-25519-pub.b64')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, R_25519)
        # No trailing EOL after the base64 data
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_key_load/ecc-25519-pub-2.b64')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, R_25519)
        # Extra spaces/eols/tabs after the base64 data
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_key_load/ecc-25519-pub-3.b64')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, R_25519)
        # Invalid symbols after the base64 data
        clear_keyrings()
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_key_load/ecc-25519-pub-4.b64')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*wrong base64 padding: ==zz.*Failed to init/check dearmor.*failed to import key\(s\) from .*, stopping.*')
        # Binary data size is multiple of 3, single base64 line
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_key_load/ecc-p256k1-pub.b64')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, R_256K1)
        # Binary data size is multiple of 3, multiple base64 lines
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_key_load/ecc-p256k1-pub-2.b64')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, R_256K1)
        # Too long base64 trailer ('===')
        clear_keyrings()
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_armor/long_b64_trailer.b64')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*wrong base64 padding length 3.*Failed to init/check dearmor.*$')
        # Extra data after the base64-encoded data
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import-keys', data_path('test_stream_armor/b64_trailer_extra_data.b64')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*warning: extra data after the base64 stream.*Failed to init/check dearmor.*warning: not all data was processed.*')
        self.assertRegex(out, R_25519)

    def test_rnp_list_packets(self):
        KEY_P256 = data_path('test_list_packets/ecc-p256-pub.asc')
        # List packets in human-readable format
        params = ['--list-packets', KEY_P256]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_list_packets/list_standard.txt'), out,
                        'standard listing mismatch')
        # List packets with mpi values
        params = ['--mpi', '--list-packets', KEY_P256]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'packet listing with mpi failed')
        compare_file_ex(data_path('test_list_packets/list_mpi.txt'), out, 'mpi listing mismatch')
        # List packets with grip/fingerprint values
        params = ['--list-packets', KEY_P256, '--grips']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'packet listing with grips failed')
        compare_file_ex(data_path('test_list_packets/list_grips.txt'), out,
                        'grips listing mismatch')
        # List packets with raw packet contents
        params = ['--list-packets', KEY_P256, '--raw']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'packet listing with raw packets failed')
        compare_file_ex(data_path('test_list_packets/list_raw.txt'), out, 'raw listing mismatch')
        # List packets with all options enabled
        params = ['--list-packets', KEY_P256, '--grips', '--raw', '--mpi']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'packet listing with all options failed')
        compare_file_ex(data_path('test_list_packets/list_all.txt'), out, 'all listing mismatch')

        # List packets with JSON output
        params = ['--json', '--list-packets', KEY_P256]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'json packet listing failed')
        compare_file_ex(data_path('test_list_packets/list_json.txt'), out, 'json listing mismatch')
        # List packets with mpi values, JSON output
        params = ['--json', '--mpi', '--list-packets', KEY_P256]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'json mpi packet listing failed')
        compare_file_ex(data_path('test_list_packets/list_json_mpi.txt'), out,
                        'json mpi listing mismatch')
        # List packets with grip/fingerprint values, JSON output
        params = ['--json', '--grips', '--list-packets', KEY_P256]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'json grips packet listing failed')
        compare_file_ex(data_path('test_list_packets/list_json_grips.txt'), out,
                        'json grips listing mismatch')
        # List packets with raw packet values, JSON output
        params = ['--json', '--raw', '--list-packets', KEY_P256]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'json raw packet listing failed')
        compare_file_ex(data_path('test_list_packets/list_json_raw.txt'), out,
                        'json raw listing mismatch')
        # List packets with all values, JSON output
        params = ['--json', '--raw', '--list-packets', KEY_P256, '--mpi', '--grips']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'json all listing failed')
        compare_file_ex(data_path('test_list_packets/list_json_all.txt'), out,
                        'json all listing mismatch')
        # List packets with confidential values stripped
        secrets = ['ecc-p256',
                   '23674f21b2441527', 'b54fdebbb673423a5d0aa54423674f21b2441527',
                   'fc81aece90bce6e54d0d637d266109783ac8dac0',
                   '37e285e9e9851491', '40e608afbc8d62cdcc08904f37e285e9e9851491',
                   'a56dc8db8355747a809037459b4258b8a743eab5']
        params = ['--list-packets', KEY_P256, '--grips', '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'packet listing with stripped confidential values failed')
        for secret in secrets:
            self.assertNotIn(secret, out)
        self.assertRegex(out, r'(?m)^    id: hidden$')
        self.assertRegex(out, r'(?m)^    keyid: hidden-keyid-1$')
        self.assertRegex(out, r'(?m)^    keyid: hidden-keyid-2$')
        self.assertRegex(out, r'(?m)^    fingerprint: hidden-fingerprint-1$')
        self.assertRegex(out, r'(?m)^        issuer fingerprint: hidden-fingerprint-1 \(20 bytes\)$')
        self.assertRegex(out, r'(?m)^        issuer key ID: hidden-keyid-1$')
        self.assertRegex(out, r'(?m)^    grip: hidden-grip-1$')
        # List packets with confidential values stripped, JSON output
        params = ['--json', '--list-packets', KEY_P256, '--grips', '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'json packet listing with stripped values failed')
        for secret in secrets:
            self.assertNotIn(secret, out)
        self.assertIn('"userid":"hidden"', out)
        self.assertIn('"keyid":"hidden-keyid-1"', out)
        self.assertIn('"fingerprint":"hidden-fingerprint-1"', out)
        self.assertIn('"grip":"hidden-grip-1"', out)
        self.assertIn('"issuer keyid":"hidden-keyid-1"', out)
        # One-pass signature and signature issuer key id/fingerprint masking
        MSG_SIGNED = data_path('test_messages/message-signed-rsae.txt.pgp')
        secrets = ['cd4e184c0db4f372', 'd4d641aae55d758399b7bff6cd4e184c0db4f372']
        params = ['--list-packets', MSG_SIGNED, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'signed message listing with stripped values failed')
        for secret in secrets:
            self.assertNotIn(secret, out)
        self.assertRegex(out, r'(?m)^        signing key id: hidden-keyid-1$')
        self.assertRegex(out, r'(?m)^            issuer fingerprint: hidden-fingerprint-1 \(20 bytes\)$')
        self.assertRegex(out, r'(?m)^            issuer key ID: hidden-keyid-1$')
        # literal filename is not masked (it is message metadata, not a key identifier)
        self.assertIn('filename: message.txt', out)
        params = ['--json', '--list-packets', MSG_SIGNED, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'signed message json listing with stripped values failed')
        for secret in secrets:
            self.assertNotIn(secret, out)
        self.assertIn('"signer":"hidden-keyid-1"', out)
        self.assertIn('"fingerprint":"hidden-fingerprint-1"', out)
        # --mpi with --strip-confidential: key material is shown, identifiers stay hidden
        p256_secrets = ['ecc-p256',
                        '23674f21b2441527', 'b54fdebbb673423a5d0aa54423674f21b2441527',
                        'fc81aece90bce6e54d0d637d266109783ac8dac0',
                        '37e285e9e9851491', '40e608afbc8d62cdcc08904f37e285e9e9851491',
                        'a56dc8db8355747a809037459b4258b8a743eab5']
        params = ['--mpi', '--list-packets', KEY_P256, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'mpi packet listing with stripped values failed')
        for secret in p256_secrets:
            self.assertNotIn(secret, out)
        self.assertIn('ecc p: 515 bits, 0412e46e', out)
        self.assertRegex(out, r'(?m)^    keyid: hidden-keyid-1$')
        params = ['--json', '--mpi', '--list-packets', KEY_P256, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'json mpi listing with stripped values failed')
        for secret in p256_secrets:
            self.assertNotIn(secret, out)
        self.assertIn('"p.raw":"0412e46e', out)
        self.assertIn('"keyid":"hidden-keyid-1"', out)
        # --raw leaks raw bytes and cannot be combined with --strip-confidential
        params = ['--list-packets', KEY_P256, '--raw', '--strip-confidential']
        ret, out, err = run_proc(RNP, params)
        self.assertNotEqual(ret, 0, 'raw listing with stripped values must fail')
        self.assertIn('cannot be used together with --raw', err)
        params = ['--json', '--list-packets', KEY_P256, '--raw', '--strip-confidential']
        ret, out, err = run_proc(RNP, params)
        self.assertNotEqual(ret, 0, 'json raw listing with stripped values must fail')
        self.assertIn('cannot be used together with --raw', err)
        # user attribute (photo) is masked in both text and JSON output
        PHOTO = data_path('test_stream_key_load/ecc-25519-photo-pub.asc')
        params = ['--list-packets', PHOTO, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'photo packet listing with stripped values failed')
        self.assertNotIn('ecc-25519', out)
        self.assertNotIn('bytes of data', out)
        self.assertIn('userattr: hidden', out)
        params = ['--json', '--list-packets', PHOTO, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'photo json listing with stripped values failed')
        self.assertNotIn('ecc-25519', out)
        self.assertIn('"userattr":"hidden"', out)
        # replacement-key (type 100) subpacket target fingerprints are masked
        RK = data_path('replacementkey/draft-ietf-openpgp-replacementkey-09-e1.asc')
        params = ['--list-packets', RK, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'replacement key listing with stripped values failed')
        self.assertNotIn('0f0bfb42', out)
        self.assertNotIn('cb186c4f', out)
        self.assertIn('replacement key:', out)
        self.assertIn('target fingerprint: hidden-fingerprint-', out)
        params = ['--json', '--list-packets', RK, '--strip-confidential']
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'replacement key json listing with stripped values failed')
        self.assertNotIn('0f0bfb42', out)
        self.assertNotIn('cb186c4f', out)
        self.assertIn('"type.str":"replacement key"', out)
        # List packets with notations
        params = ['--list-packets', data_path('test_key_edge_cases/key-critical-notations.pgp')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*notation data: critical text = critical value.*$')
        self.assertRegex(out, r'(?s)^.*notation data: critical binary = 0x000102030405060708090a0b0c0d0e0f \(16 bytes\).*$')
        # List packets with notations via JSON
        params = ['--list-packets', '--json', data_path('test_key_edge_cases/key-critical-notations.pgp')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*\"human\":true.*\"name\":\"critical text\".*\"value\":\"critical value\".*$')
        self.assertRegex(out, r'(?s)^.*\"human\":false.*\"name\":\"critical binary\".*\"value\":\"000102030405060708090a0b0c0d0e0f\".*$')
        # List test file with critical notation
        params = ['--list-packets', data_path('test_messages/message.txt.signed.crit-notation')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*:type 20, len 35, critical.*notation data: critical text = critical value.*$')
        # List signature with signer's userid subpacket
        params = ['--list-packets', data_path(MSG_SIG_CRCR)]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*:type 28, len 9.*signer\'s user ID: alice@rnp.*$')
        # JSON list signature with signer's userid subpacket
        params = ['--list-packets', '--json', data_path(MSG_SIG_CRCR)]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*"type.str":"signer\'s user ID".*"length":9.*"uid":"alice@rnp".*$')
        # List signature with reason for revocation subpacket
        KEY = data_path('test_uid_validity/key-sig-revocation.pgp')
        params = ['--list-packets', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*:type 29, len 24.*reason for revocation: 32 \(No longer valid\).*message: Testing revoked userid.*$')
        # JSON list signature with reason for revocation subpacket
        params = ['--list-packets', '--json', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*"type.str":"reason for revocation".*"code":32.*"message":"Testing revoked userid.".*$')
        # v5 public key
        KEY = data_path('test_stream_key_load/v5-rsa-pub.asc')
        params = ['--list-packets', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*v5 public key material length: 391.*v5 public key material length: 391.*$')
        self.assertNotRegex(out, r'(?s)^.*v5 s2k length.*$')
        self.assertNotRegex(out, r'(?s)^.*v5 secret key data length.*$')
        params = ['--list-packets', '--json', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*"v5 public key material length":391.*"v5 public key material length":391.*$')
        self.assertNotRegex(out, r'(?s)^.*"v5 s2k length".*$')
        self.assertNotRegex(out, r'(?s)^.*"v5 secret key data length".*$')
        # v5 secret key
        KEY = data_path('test_stream_key_load/v5-rsa-sec.asc')
        params = ['--list-packets', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*v5 s2k length: 28.*v5 secret key data length: 988.*v5 s2k length: 28.*v5 secret key data length: 987.*$')
        params = ['--list-packets', '--json', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*"v5 s2k length":28.*"v5 secret key data length":988.*"v5 s2k length":28.*"v5 secret key data length":987.*$')
        # key with designated revoker packet
        KEY = data_path('test_stream_key_load/ecc-p256-desigrevoked-25519-pub.asc')
        params = ['--list-packets', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*revocation key.*class.*128.*$')
        params = ['--list-packets', '--json', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*"revocation key".*"class":128.*$')
        # primary userid subpackets
        KEY = data_path('test_uid_validity/key-uids-pub.pgp')
        params = ['--list-packets', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.* primary user ID: 1.*$')
        params = ['--list-packets', '--json', KEY]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*"primary":true.*$')

    def test_rnp_list_packets_trailing_data(self):
        '''Issue #2675: trailing data after the armor END line (e.g. a blank
        line or a mail signature) made --list-packets fail with no output.
        Trailing non-armored data must end the dump instead of failing it,
        while two concatenated armored messages must still both be listed
        (issue #2036).'''
        MSG = data_path('test_messages/message.txt.asc')
        # Baseline listing of a single armored signature
        ret, out1, _ = run_proc(RNP, ['--list-packets', MSG])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn(':armored input', out1)
        self.assertIn('Signature packet', out1)
        with open(MSG, 'rb') as f:
            armored = f.read().decode('utf-8')

        # The same message followed by trailing text: the listing must not change
        [trailfile] = reg_workfiles('list-packets-trailing', '.asc')
        with open(trailfile, 'w+') as f:
            f.write(armored + '\n-- \nTrailing mail signature.\n')
        ret, out2, _ = run_proc(RNP, ['--list-packets', trailfile])
        self.assertEqual(ret, 0, 'packet listing failed on trailing data')
        self.assertEqual(out1, out2, 'trailing text must not change the packet listing')
        # JSON output of the trailing-data message must work as well
        ret, js2, _ = run_proc(RNP, ['--json', '--list-packets', trailfile])
        self.assertEqual(ret, 0, 'json packet listing failed on trailing data')
        self.assertIn('"tag":2,', js2)

        # Two armored messages in one file must both be dumped
        [twofile] = reg_workfiles('list-packets-two', '.asc')
        with open(twofile, 'w+') as f:
            f.write(armored + armored)
        ret, out3, _ = run_proc(RNP, ['--list-packets', twofile])
        self.assertEqual(ret, 0, 'packet listing of two armored messages failed')
        self.assertEqual(out3.count('Signature packet'), 2,
                         'both armored messages must be listed')
        ret, js3, _ = run_proc(RNP, ['--json', '--list-packets', twofile])
        self.assertEqual(ret, 0, 'json listing of two armored messages failed')
        self.assertEqual(js3.count('"tag":2,'), 2, 'both armored messages must be json-listed')

    def test_rnp_list_packets_edge_cases(self):
        KEY_EMPTY_UID = data_path('test_key_edge_cases/key-empty-uid.pgp')
        # List empty key packets
        params = ['--list-packets', data_path('test_key_edge_cases/key-empty-packets.pgp')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-empty-packets.txt'), out,
                        'key-empty-packets listing mismatch')

        # List empty key packets json
        params = ['--list-packets', '--json', data_path('test_key_edge_cases/key-empty-packets.pgp')]
        ret, _, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)

        # List empty uid
        params = ['--list-packets', KEY_EMPTY_UID]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-empty-uid.txt'), out,
                        'key-empty-uid listing mismatch')

        # List empty uid with raw packet contents
        params = ['--list-packets', '--raw', KEY_EMPTY_UID]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-empty-uid-raw.txt'), out,
                        'key-empty-uid-raw listing mismatch')

        # List empty uid packet contents to JSON
        params = ['--list-packets', '--json', KEY_EMPTY_UID]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-empty-uid.json'), out,
                        'key-empty-uid json listing mismatch')

        # List experimental subpackets
        params = ['--list-packets', data_path('test_key_edge_cases/key-subpacket-101-110.pgp')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-subpacket-101-110.txt'), out,
                        'key-subpacket-101-110 listing mismatch')

        # List experimental subpackets JSON
        params = ['--list-packets', '--json', data_path('test_key_edge_cases/key-subpacket-101-110.pgp')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-subpacket-101-110.json'), out,
                        'key-subpacket-101-110 json listing mismatch')

        # List malformed signature
        params = ['--list-packets', data_path('test_key_edge_cases/key-malf-sig.pgp')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-malf-sig.txt'), out,
                        'key-malf-sig listing mismatch')

        # List malformed signature JSON
        params = ['--list-packets', '--json', data_path('test_key_edge_cases/key-malf-sig.pgp')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        compare_file_ex(data_path('test_key_edge_cases/key-malf-sig.json'), out,
                        'key-malf-sig json listing mismatch')

    def test_debug_log(self):
        if RNP_CAST5:
            run_proc(RNPK, ['--homedir', data_path(KEYRING_DIR_1), '--list-keys', '--debug', '--all'])
        run_proc(RNPK, ['--homedir', data_path(KEYRING_DIR_2), '--list-keys', '--debug', '--all'])
        if RNP_G10:
            run_proc(RNPK, ['--homedir', data_path(KEYRING_DIR_3), '--list-keys', '--debug', '--all'])
            run_proc(RNPK, ['--homedir', data_path(SECRING_G10),
                            '--list-keys', '--debug', '--all'])

    def test_pubring_loading(self):
        NO_PUBRING = r'(?s)^.*warning: keyring at path \'.*/pubring.gpg\' doesn\'t exist.*$'
        EMPTY_HOME = r'(?s)^.*Keyring directory .* is empty.*rnpkeys.*GnuPG.*'
        NO_USERID = 'No userid or default key for operation'

        test_dir = tempfile.mkdtemp(prefix='rnpctmp')
        test_data = data_path(MSG_TXT)
        output = os.path.join(test_dir, 'output')
        params = ['--symmetric', '--password', 'pass', '--homedir', test_dir, test_data, '--output', output]
        ret, _, err = run_proc(RNP, ['--encrypt'] + params)
        self.assertEqual(ret, 1, 'encrypt w/o pubring didn\'t fail')
        self.assertNotRegex(err, NO_PUBRING, 'wrong no-keyring message')
        self.assertRegex(err, EMPTY_HOME)
        self.assertIn(NO_USERID, err, 'Unexpected no key output')
        self.assertIn('Failed to build recipients key list', err, 'Unexpected key list output')

        ret, _, err = run_proc(RNP, ['--sign'] + params)
        self.assertEqual(ret, 1, 'sign w/o pubring didn\'t fail')
        self.assertNotRegex(err, NO_PUBRING, 'wrong failure output')
        self.assertRegex(err, EMPTY_HOME)
        self.assertIn(NO_USERID, err, 'wrong no userid message')
        self.assertIn('Failed to build signing keys list', err, 'wrong signing list failure message')

        ret, _, err = run_proc(RNP, ['--clearsign'] + params)
        self.assertEqual(ret, 1, 'clearsign w/o pubring didn\'t fail')
        self.assertNotRegex(err, NO_PUBRING, 'wrong clearsign no pubring message')
        self.assertRegex(err, EMPTY_HOME)
        self.assertIn(NO_USERID, err, 'Unexpected clearsign no key output')
        self.assertIn('Failed to build signing keys list', err, 'Unexpected clearsign key list output')

        ret, _, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, 'symmetric w/o pubring failed')

        shutil.rmtree(test_dir)

    def test_homedir_accessibility(self):
        ret, _, err = run_proc(RNPK, ['--homedir', os.path.join(RNPDIR, 'non-existing'), '--generate', '--password=none'])
        self.assertNotEqual(ret, 0, 'failed to check for homedir accessibility')
        self.assertRegex(err, r'(?s)^.*Home directory .*.rnp.non-existing.* does not exist or is not writable!')
        self.assertRegex(err, RE_KEYSTORE_INFO)
        os.mkdir(os.path.join(RNPDIR, 'existing'), 0o700)
        ret, _, err = run_proc(RNPK, ['--homedir', os.path.join(RNPDIR, 'existing'), '--generate', '--password=none'])
        self.assertEqual(ret, 0, 'failed to use writable and existing homedir')
        self.assertNotRegex(err, r'(?s)^.*Home directory .* does not exist or is not writable!')
        self.assertNotRegex(err, RE_KEYSTORE_INFO)

    def test_homedir_tilde(self):
        """--homedir expands ~, ~/, and ~user/ (issue #110)."""
        from unittest.mock import patch
        home = os.path.join(WORKDIR, 'tildehome')
        sub = os.path.join(home, 'sub')
        os.makedirs(sub, 0o700)
        self.addCleanup(shutil.rmtree, home, True)
        env = dict(os.environ, HOME=home)
        with patch.dict(os.environ, env, clear=True):
            ret, _, err = run_proc(RNPK, ['--homedir', sub, '--generate', '--password=none'])
            self.assertEqual(ret, 0, 'key generation failed: ' + err)
            ret, out, err = run_proc(RNPK, ['--homedir=~/sub', '--list-keys'])
            self.assertEqual(ret, 0, '~ expansion failed: ' + err)
            self.assertRegex(out, r'(?s)^.*key.*found.*')
            ret, out, err = run_proc(RNPK, ['--homedir=~/sub/', '--list-keys'])
            self.assertEqual(ret, 0, '~/ expansion with trailing slash failed: ' + err)
            self.assertRegex(out, r'(?s)^.*key.*found.*')
            ret, _, err = run_proc(RNPK, ['--homedir', home, '--generate', '--password=none'])
            self.assertEqual(ret, 0, 'key generation failed: ' + err)
            ret, out, err = run_proc(RNPK, ['--homedir=~', '--list-keys'])
            self.assertEqual(ret, 0, '~ expansion to home failed: ' + err)
            self.assertRegex(out, r'(?s)^.*key.*found.*')
            ret, _, err = run_proc(RNPK, ['--homedir=~rnp-no-such-user/x', '--list-keys'])
            self.assertNotEqual(ret, 0, 'unknown user in tilde path must not resolve')
            self.assertIn("Home directory '~rnp-no-such-user/x' does not exist", err)

    def test_no_home_dir(self):
        del os.environ['HOME']
        ret, _, _ = run_proc(RNP, ['-v', 'non-existing.pgp'])
        # With the getpwuid HOME fallback (file-utils.cpp), rnp resolves a real
        # home directory even when HOME is unset. Exit code depends on whether
        # the fallback home has a usable keystore -- just assert non-zero.
        self.assertNotEqual(ret, 0, 'rnp must exit non-zero without HOME env')

    def test_home_dir_fallback(self):
        """When HOME/USERPROFILE is unset, rnp must still resolve a home dir via
        the system fallback (getpwuid on POSIX, SHGetFolderPathW on Windows)
        rather than crashing or returning an empty path. Verifies that
        rnp --version runs successfully with the fallback."""
        from unittest.mock import patch
        env_without_home = {k: v for k, v in os.environ.items()
                            if k not in ('HOME', 'USERPROFILE', 'LANG', 'LC_ALL')}
        with patch.dict(os.environ, env_without_home, clear=True):
            ret, out, _ = run_proc(RNP, ['--version'])
            self.assertEqual(ret, 0, 'rnp --version must succeed with HOME/USERPROFILE unset')
            self.assertRegex(out, r'(?s)^.*rnp.*version.*', 'expected version banner in output')

    @unittest.skipUnless(is_windows(), 'Windows USERPROFILE fallback')
    def test_windows_home_detection(self):
        """Issue #2134: with HOME absent, Windows must still detect the home
        directory via USERPROFILE, and rnpkeys must not report
        "Home directory '' does not exist or is not writable!"."""
        from unittest.mock import patch
        # Build a keyring in <workdir>/profhome/.rnp so the default home
        # detection (detected home + '.rnp') finds real keys when rnp falls
        # back to USERPROFILE.
        profhome = os.path.join(WORKDIR, 'profhome')
        prof_rnpdir = os.path.join(profhome, '.rnp')
        os.makedirs(prof_rnpdir, 0o700)
        ret, _, err = run_proc(RNPK, ['--homedir', prof_rnpdir, '--generate', '--password=none'])
        self.assertEqual(ret, 0, 'key generation into the profile home failed: ' + err)
        env_no_home = {k: v for k, v in os.environ.items()
                       if k not in ('HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH',
                                    'LANG', 'LC_ALL')}
        env_no_home['USERPROFILE'] = profhome
        with patch.dict(os.environ, env_no_home, clear=True):
            ret, out, err = run_proc(RNPK, ['--list-keys'])
            self.assertEqual(ret, 0, 'rnpkeys must detect the home via USERPROFILE: ' + err)
            self.assertRegex(out, r'(?s)^.*key.*found.*', 'expected the generated key to be listed')
            self.assertNotRegex(err, r"Home directory '' does not exist",
                                'the empty-home-dir failure of #2134 must not appear')

    def test_exit_codes(self):
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--help'])
        self.assertEqual(ret, 0, 'invalid exit code of \'rnp --help\'')
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--help'])
        self.assertEqual(ret, 0, 'invalid exit code of \'rnpkeys --help\'')
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--unknown-option', '--help'])
        self.assertNotEqual(ret, 0, 'rnp should return non-zero exit code for unknown command line options')
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--unknown-option', '--help'])
        self.assertNotEqual(ret, 0, 'rnpkeys should return non-zero exit code for unknown command line options')

    def test_no_arguments(self):
        """rnp and rnpkeys called without any arguments (argc < 2) must print
        the usage message and exit with a non-zero code."""
        # rnp exits with EXIT_ERROR (2) and prints the same usage as --help
        ret, out, _ = run_proc(RNP, [])
        self.assertEqual(ret, 2, 'invalid exit code of \'rnp\' without arguments')
        self.assertRegex(out, r'(?s)^.*Usage: rnp --command \[options\] \[files\].*$')
        _, hlp, _ = run_proc(RNP, ['--help'])
        self.assertEqual(out, hlp, 'rnp without arguments must print the --help output')
        # rnpkeys exits with EXIT_FAILURE (1) and prints the same usage as --help
        ret, out, _ = run_proc(RNPK, [])
        self.assertEqual(ret, 1, 'invalid exit code of \'rnpkeys\' without arguments')
        self.assertRegex(out, r'(?s)^.*Usage: rnpkeys --command \[options\] \[files\].*$')
        _, hlp, _ = run_proc(RNPK, ['--help'])
        self.assertEqual(out, hlp, 'rnpkeys without arguments must print the --help output')

    def test_input_from_specifier(self):
        KEY_LIST = r'(?s)^.*' \
            r'1 key found.*' \
            r'pub\s+EdDSA 255.*\[SC\].*' \
            r'73ed cc91 19af c8e2 dbbd cde5 0451 4096 69ff de3c.*$'
        NO_KEY_LIST = r'(?s)^.*' \
            r'Key\(s\) not found.*$'
        WRONG_VAR = r'(?s)^.*' \
            r'Failed to get value of the environment variable \'SOMETHING_UNSET\'.*' \
            r'Failed to create input for env:SOMETHING_UNSET.*$'
        WRONG_DATA = r'(?s)^.*' \
            r'failed to import key\(s\) from env:KEY_FILE, stopping.*$'
        PGP_MSG = r'(?s)^.*' \
            r'-----BEGIN PGP MESSAGE-----.*' \
            r'-----END PGP MESSAGE-----.*$'
        ENV_KEY = 'env:KEY_FILE'

        clear_keyrings()
        # Import key from the stdin
        ktext = file_text(data_path(KEY_ALICE_SEC))
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', '-'], ktext)
        self.assertEqual(ret, 0, 'failed to import key from stdin')
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, KEY_LIST, KEY_LIST_WRONG)
        # Cleanup and import key from the env variable
        clear_keyrings()
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertNotEqual(ret, 0, 'no key list failed')
        self.assertRegex(out, NO_KEY_LIST, KEY_LIST_WRONG)
        # Pass unset variable
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', 'env:SOMETHING_UNSET'])
        self.assertNotEqual(ret, 0, 'key import from env must fail')
        self.assertRegex(err, WRONG_VAR, 'wrong output')
        # Pass incorrect value in environment variable
        os.environ['KEY_FILE'] = "something"
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', ENV_KEY])
        self.assertNotEqual(ret, 0, 'key import failed')
        self.assertRegex(err, WRONG_DATA, 'wrong output')
        # Now import the correct key
        os.environ['KEY_FILE'] = ktext
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', ENV_KEY])
        self.assertEqual(ret, 0, 'key import failed')
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0, KEY_LIST_FAILED)
        self.assertRegex(out, KEY_LIST, KEY_LIST_WRONG)

        # Sign message from the stdin, using the env keyfile
        ret, out, _ = run_proc(RNP, ['-s', '-', '--password', 'password', '--armor', '--keyfile', ENV_KEY], 'Message to sign')
        self.assertEqual(ret, 0, 'Message signing failed')
        self.assertRegex(out, PGP_MSG, 'wrong signing output')
        os.environ['SIGN_MSG'] = out
        # Verify message from the env variable
        ret, out, _ = run_proc(RNP, ['-d', 'env:SIGN_MSG', '--keyfile', ENV_KEY])
        self.assertEqual(ret, 0, 'Message verification failed')
        self.assertEqual(out, 'Message to sign', 'wrong verification output')

    def test_output_to_specifier(self):
        src, enc, encasc, dec = reg_workfiles('source', '.txt', EXT_PGP, EXT_ASC, '.dec')
        with open(src, 'w+') as f:
            f.write('Hello world')
        # Encrypt file and make sure result is stored with .pgp extension
        ret, out, _ = run_proc(RNP, ['-c', src, '--password', 'password'])
        self.assertEqual(ret, 0, ENC_FAILED)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '-d', enc, '--output', dec, '--password', 'password'])
        self.assertEqual(ret, 0, DEC_FAILED)
        self.assertEqual(file_text(src), file_text(dec), DEC_DIFFERS)
        remove_files(enc, dec)
        # Encrypt file with armor and make sure result is stored with .asc extension
        ret, _, _ = run_proc(RNP, ['-c', src, '--armor', '--password', 'password'])
        self.assertEqual(ret, 0, ENC_FAILED)
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '-d', encasc, '--output', '-', '--password', 'password'])
        self.assertEqual(ret, 0, DEC_FAILED)
        self.assertEqual(file_text(src), out, DEC_DIFFERS)
        remove_files(encasc)
        # Encrypt file and write result to the stdout
        ret, out, _ = run_proc(RNP, ['-c', src, '--armor', '--output', '-', '--password', 'password'])
        self.assertEqual(ret, 0, ENC_FAILED)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '-d', '--output', dec, '--password', 'password', '-'], out)
        self.assertEqual(ret, 0, DEC_FAILED)
        self.assertEqual(file_text(src), file_text(dec), DEC_DIFFERS)
        remove_files(dec)
        # Encrypt file and write armored result to the stdout
        ret, out, _ = run_proc(RNP, ['-c', src, '--armor', '--output', '-', '--password', 'password'])
        self.assertEqual(ret, 0, ENC_FAILED)
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '-d', '--output', '-', '--password', 'password', '-'], out)
        self.assertEqual(ret, 0, DEC_FAILED)
        self.assertEqual(file_text(src), out, DEC_DIFFERS)
        # Encrypt stdin and write result to the stdout
        srctxt = file_text(src)
        ret, out, _ = run_proc(RNP, ['-c', '--armor', '--password', 'password'], srctxt)
        self.assertEqual(ret, 0, ENC_FAILED)
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '-d', '--password', 'password'], out)
        self.assertEqual(ret, 0, DEC_FAILED)
        self.assertEqual(out, srctxt, DEC_DIFFERS)
        # Encrypt stdin and attempt to write to non-existing dir
        ret, _, err = run_proc(RNP, ['-c', '--armor', '--password', 'password', '--output', 'nonexisting/output.pgp'], srctxt)
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*init_tmpfile_dest.*failed to create temporary file.*output\.pgp\.rnp-tmp\..*Error 2.*$')
        self.assertNotRegex(err, r'(?s)^.*failed to initialize encryption.*$')
        self.assertRegex(err, r'(?s)^.*failed to open source or create output.*$')
        # Sign stdin and then verify it using non-existing directory for output
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--armor', '--password', 'password', '-s'], srctxt)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*BEGIN PGP MESSAGE.*END PGP MESSAGE.*$')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '-v', '--output', 'nonexisting/output.pgp'], out)
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*init_tmpfile_dest.*failed to create temporary file.*output\.pgp\.rnp-tmp\..*Error 2.*$')

    def test_verify_loads_secret_keyring_on_demand(self):
        src, enc = reg_workfiles('lazysec', '.txt', '.pgp')
        with open(src, 'w+') as f:
            f.write('Encrypted and signed message')
        # Use RNPDIR2 so the test does not depend on the shared keyring left
        # by earlier tests in the class.
        rnp_genkey_rsa(KEY_ENCRYPT, homedir=RNPDIR2)
        rnp_genkey_rsa(KEY_SIGN_GPG, homedir=RNPDIR2)
        rnp_encrypt_and_sign_file(src, enc, [KEY_ENCRYPT], [], [KEY_SIGN_GPG], [PASSWORD],
                                  homedir=RNPDIR2)
        # -v does not preload the secret keyring, but must decrypt the outer
        # layer by loading it on demand when the key provider asks for the key.
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-v', enc])
        self.assertEqual(ret, 0, err)
        self.assertRegex(err, RE_RNP_GOOD_SIGNATURE)
        self.assertRegex(err, r'uid\s+signing@gpg')
        clear_workfiles()

    def test_for_your_eyes_only(self):
        src, enc, enc2, dec = reg_workfiles('eyes', '.txt', '.pgp', '.pgp2', '.out')
        with open(src, 'w+') as f:
            f.write('For your eyes only')
        # Encrypt and mark the message as for your eyes only
        ret, out, err = run_proc(RNP, ['-c', src, '--password', PASSWORD,
                                       '--for-your-eyes-only', '--output', enc])
        self.assertEqual(ret, 0, err)
        ret, out, err = run_proc(RNP, ['--password', PASSWORD, '--list-packets', '--decrypt', enc])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'(?s)^.*filename: _CONSOLE.*$')
        # Writing the message to a file is refused by default
        ret, out, err = run_proc(RNP, ['--password', PASSWORD, '-d', enc, '--output', dec])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r"(?s)^.*for your eyes only.*_CONSOLE.*$")
        self.assertFalse(os.path.exists(dec))
        # Writing to stdout is allowed
        ret, out, err = run_proc(RNP, ['--password', PASSWORD, '-d', enc, '--output', '-'])
        self.assertEqual(ret, 0, err)
        self.assertEqual(out, 'For your eyes only')
        # --force overrides the file refusal
        ret, out, err = run_proc(RNP, ['--password', PASSWORD, '-d', enc, '--output', dec,
                                       '--force'])
        self.assertEqual(ret, 0, err)
        self.assertEqual(file_text(dec), file_text(src))
        # --for-your-eyes-only cannot be combined with --set-filename
        ret, out, err = run_proc(RNP, ['-c', src, '--password', PASSWORD,
                                       '--for-your-eyes-only', '--set-filename', 'other',
                                       '--output', enc2])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'--for-your-eyes-only cannot be combined with --set-filename')
        self.assertFalse(os.path.exists(enc2))
        clear_workfiles()

    def test_literal_filename(self):
        EMPTY_FNAME = r'(?s)^.*literal data packet.*mode b.*created 0, name="".*$'
        HELLO_FNAME = r'(?s)^.*literal data packet.*mode b.*created 0, name="hello".*$'
        src, enc = reg_workfiles('source', '.txt', EXT_PGP)
        with open(src, 'w+') as f:
            f.write('Literal filename check')
        # Encrypt file and make sure it's name is stored in literal data packet
        ret, out, _ = run_proc(RNP, ['-c', src, '--password', 'password'])
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', 'password', '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*literal data packet.*mode b.*created \d+.*name="source.txt".*$')
        remove_files(enc)
        # Encrypt file, overriding it's name
        ret, out, _ = run_proc(RNP, ['--set-filename', 'hello', '-c', src, '--password', 'password'])
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', 'password', '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, HELLO_FNAME)
        remove_files(enc)
        # Encrypt file, using empty name
        ret, out, _ = run_proc(RNP, ['--set-filename', '', '-c', src, '--password', 'password'])
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', 'password', '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, EMPTY_FNAME)
        remove_files(enc)
        # Encrypt stdin, making sure empty name is stored
        ret, out, _ = run_proc(RNP, ['-c', '--password', 'password', '--output', enc], 'Data from stdin')
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', 'password', '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, EMPTY_FNAME)
        remove_files(enc)
        # Encrypt stdin, setting the file name
        ret, out, _ = run_proc(RNP, ['--set-filename', 'hello', '-c', '--password', 'password', '--output', enc], 'Data from stdin')
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', 'password', '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, HELLO_FNAME)
        remove_files(enc)
        # Encrypt env, making sure empty name is stored
        ret, out, _ = run_proc(RNP, ['-c', 'env:HOME', '--password', 'password', '--output', enc])
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', 'password', '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, EMPTY_FNAME)
        remove_files(enc)
        # Encrypt env, setting the file name
        ret, out, _ = run_proc(RNP, ['--set-filename', 'hello', '-c', 'env:HOME', '--password', 'password', '--output', enc])
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(GPG, ['--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', 'password', '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, HELLO_FNAME)
        remove_files(enc)

    def test_empty_keyrings(self):
        NO_KEYRING = r'(?s)^.*' \
            r'warning: keyring at path \'.*.\.rnp.pubring\.gpg\' doesn\'t exist.*' \
            r'warning: keyring at path \'.*.\.rnp.secring\.gpg\' doesn\'t exist.*$'
        EMPTY_KEYRING = r'(?s)^.*' \
            r'Warning: no keys were loaded from the keyring \'.*.\.rnp.pubring\.gpg\'.*' \
            r'Warning: no keys were loaded from the keyring \'.*.\.rnp.secring\.gpg\'.*$'
        PUB_IMPORT = r'(?s)^.*pub\s+255/EdDSA 0451409669ffde3c .* \[SC\].*$'
        EMPTY_SECRING = r'(?s)^.*Warning: no keys were loaded from the keyring \'.*\.rnp.secring.gpg\'.*$'
        SEC_IMPORT = r'(?s)^.*sec\s+255/EdDSA 0451409669ffde3c .* \[SC\].*$'
        EMPTY_HOME = r'(?s)^.*Keyring directory .* is empty.*rnpkeys.*GnuPG.*'

        os.rename(RNPDIR, RNPDIR + '-old')
        os.environ['HOME'] = WORKDIR
        try:
            self.assertFalse(os.path.isdir(RNPDIR), '.rnp directory should not exists')
            src, enc, dec = reg_workfiles('source', '.txt', EXT_PGP, '.dec')
            random_text(src, 2000)
            # Run symmetric encryption/decryption without .rnp home directory
            ret, _, err = run_proc(RNP, ['-c', src, '--password', 'password'])
            self.assertEqual(ret, 0, 'Symmetric encryption without home failed')
            self.assertNotRegex(err, NO_KEYRING, 'No keyring msg in encryption output')
            ret, _, err = run_proc(RNP, ['-d', enc, '--password', 'password', '--output', dec])
            self.assertEqual(ret, 0, 'Symmetric decryption without home failed')
            self.assertNotRegex(err, NO_KEYRING, 'No keyring msg in decryption output')
            self.assertRegex(err, EMPTY_HOME)
            self.assertIn(WORKDIR, err, 'No workdir in decryption output')
            compare_files(src, dec, DEC_DIFFERS)
            remove_files(enc, dec)
            # Import key without .rnp home directory
            ret, out, err = run_proc(RNPK, ['--import', data_path(KEY_ALICE_PUB)])
            self.assertEqual(ret, 0, 'Key import failed without home')
            self.assertNotRegex(err, NO_KEYRING, 'No keyring msg in key import output')
            self.assertRegex(err, EMPTY_HOME)
            self.assertIn(WORKDIR, err, 'No workdir in key import output')
            self.assertRegex(out, PUB_IMPORT, 'Wrong key import output')
            ret, out, err = run_proc(RNPK, ['--import', data_path(KEY_ALICE_SEC)])
            self.assertEqual(ret, 0, 'Secret key import without home failed')
            self.assertNotRegex(err, NO_KEYRING, 'no keyring message in key import output')
            self.assertNotRegex(err, EMPTY_HOME)
            self.assertRegex(err, EMPTY_SECRING, 'no empty secring in key import output')
            self.assertIn(WORKDIR, err, 'no workdir in key import output')
            self.assertRegex(out, SEC_IMPORT, 'Wrong secret key import output')
            # Run with empty .rnp home directory
            shutil.rmtree(RNPDIR, ignore_errors=True)
            os.mkdir(RNPDIR, 0o700)
            ret, _, err = run_proc(RNP, ['-c', src, '--password', 'password'])
            self.assertEqual(ret, 0)
            self.assertNotRegex(err, NO_KEYRING)
            ret, out, err = run_proc(RNP, ['-d', enc, '--password', 'password', '--output', dec])
            self.assertEqual(ret, 0, 'Symmetric decryption failed')
            self.assertRegex(err, EMPTY_HOME)
            self.assertNotRegex(err, NO_KEYRING, 'No keyring message in decryption output')
            self.assertIn(WORKDIR, err, 'No workdir in decryption output')
            compare_files(src, dec, DEC_DIFFERS)
            remove_files(enc, dec)
            # Import key with empty .rnp home directory
            ret, out, err = run_proc(RNPK, ['--import', data_path(KEY_ALICE_PUB)])
            self.assertEqual(ret, 0, 'Public key import with empty home failed')
            self.assertNotRegex(err, NO_KEYRING, 'No keyring message in key import output')
            self.assertRegex(err, EMPTY_HOME)
            self.assertIn(WORKDIR, err, 'No workdir in key import output')
            self.assertRegex(out, PUB_IMPORT, 'Wrong pub key import output')
            ret, out, err = run_proc(RNPK, ['--import', data_path(KEY_ALICE_SEC)])
            self.assertEqual(ret, 0, 'Secret key import failed')
            self.assertNotRegex(err, NO_KEYRING, 'No-keyring message in secret key import output')
            self.assertRegex(err, EMPTY_SECRING, 'No empty secring msg in secret key import output')
            self.assertNotRegex(err, EMPTY_HOME)
            self.assertIn(WORKDIR, err, 'No workdir in secret key import output')
            self.assertRegex(out, SEC_IMPORT, 'wrong secret key import output')
            if not is_windows():
                # Attempt to import with non-writable HOME: the keystore cannot be
                # updated, so the import must fail (issue #2213)
                newhome = os.path.join(WORKDIR, 'new')
                os.mkdir(newhome, 0o400)
                os.environ['HOME'] = newhome
                ret, out, err = run_proc(RNPK, ['--import', data_path(KEY_ALICE_PUB)])
                self.assertEqual(ret, 1)
                self.assertRegex(err, r'(?s)^.*Warning: home directory \'.*new\' is not writable.*')
                self.assertRegex(err, r'(?s)^.*failed to write pubring to path .*pubring\.gpg.*')
                self.assertNotRegex(err, RE_KEYSTORE_INFO)
                self.assertIn(WORKDIR, err)
                os.environ['HOME'] = WORKDIR
                shutil.rmtree(newhome, ignore_errors=True)
                # Attempt to load keyring with invalid permissions
                os.chmod(os.path.join(RNPDIR, PUBRING), 0o000)
                ret, out, err = run_proc(RNPK, ['--list-keys'])
                self.assertEqual(ret, 0)
                self.assertRegex(err, r'(?s)^.*Warning: failed to open keyring at path \'.*pubring\.gpg\' for reading.')
                self.assertRegex(out, r'(?s)^.*Alice <alice@rnp>')
                os.chmod(os.path.join(RNPDIR, SECRING), 0o000)
                ret, out, err = run_proc(RNPK, ['--list-keys'])
                self.assertEqual(ret, 1)
                self.assertRegex(err, r'(?s)^.*Warning: failed to open keyring at path \'.*pubring\.gpg\' for reading.')
                self.assertRegex(err, r'(?s)^.*Warning: failed to open keyring at path \'.*secring\.gpg\' for reading.')
                self.assertRegex(out, r'(?s)^.*Key\(s\) not found.')
            # Attempt to load keyring with random data
            shutil.rmtree(RNPDIR, ignore_errors=True)
            os.mkdir(RNPDIR, 0o700)
            random_text(os.path.join(RNPDIR, PUBRING), 1000)
            random_text(os.path.join(RNPDIR, SECRING), 1000)
            ret, out, err = run_proc(RNPK, ['--list-keys'])
            self.assertEqual(ret, 1)
            self.assertRegex(err, r'(?s)^.*Error: failed to load keyring from \'.*pubring\.gpg\'')
            self.assertNotRegex(err, r'(?s)^.*Error: failed to load keyring from \'.*secring\.gpg\'')
            # Run with .rnp home directory with empty keyrings
            shutil.rmtree(RNPDIR, ignore_errors=True)
            os.mkdir(RNPDIR, 0o700)
            random_text(os.path.join(RNPDIR, PUBRING), 0)
            random_text(os.path.join(RNPDIR, SECRING), 0)
            ret, out, err = run_proc(RNP, ['-c', src, '--password', 'password'])
            self.assertEqual(ret, 0, 'Symmetric encryption failed')
            self.assertNotRegex(err, EMPTY_KEYRING, 'Invalid encryption output')
            ret, out, err = run_proc(RNP, ['-d', enc, '--password', 'password', '--output', dec])
            self.assertEqual(ret, 0, 'Symmetric decryption failed')
            self.assertRegex(err, EMPTY_KEYRING, 'wrong decryption output')
            self.assertIn(WORKDIR, err, 'wrong decryption output')
            compare_files(src, dec, DEC_DIFFERS)
            remove_files(enc, dec)
            # Import key with empty keyrings in .rnp home directory
            ret, out, err = run_proc(RNPK, ['--import', data_path(KEY_ALICE_PUB)])
            self.assertEqual(ret, 0, 'Public key import failed')
            self.assertRegex(err, EMPTY_KEYRING, 'No empty keyring msg in key import output')
            self.assertIn(WORKDIR, err, 'No workdir in empty keyring key import output')
            self.assertRegex(out, PUB_IMPORT, 'Wrong pubkey import output')
            ret, out, err = run_proc(RNPK, ['--import', data_path(KEY_ALICE_SEC)])
            self.assertEqual(ret, 0, 'Secret key import failed')
            self.assertNotRegex(err, EMPTY_KEYRING, 'No empty keyring in key import output')
            self.assertRegex(err, EMPTY_SECRING, 'No empty secring in key import output')
            self.assertIn(WORKDIR, err, 'wrong key import output')
            self.assertRegex(out, SEC_IMPORT, 'wrong secret key import output')
        finally:
            shutil.rmtree(RNPDIR, ignore_errors=True)
            os.rename(RNPDIR + '-old', RNPDIR)

    def test_alg_aliases(self):
        src, enc = reg_workfiles('source', '.txt', EXT_PGP)
        with open(src, 'w+') as f:
            f.write('Hello world')
        # Encrypt file but forget to pass cipher name
        ret, _, err = run_proc(RNP, ['-c', src, '--password', 'password', '--cipher'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*rnp(|\.exe): option( .--cipher.|) requires an argument.*')
        # Encrypt file using the unknown symmetric algorithm
        ret, _, err = run_proc(RNP, ['-c', src, '--cipher', 'bad', '--password', 'password'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Unsupported encryption algorithm: bad.*$')
        # Encrypt file but forget to pass hash algorithm name
        ret, _, err = run_proc(RNP, ['-c', src, '--password', 'password', '--hash'])
        self.assertNotEqual(ret, 0)
        # Encrypt file using the unknown hash algorithm
        ret, _, err = run_proc(RNP, ['-c', src, '--hash', 'bad', '--password', 'password'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Unsupported hash algorithm: bad.*$')
        # Encrypt file using the AES algorithm instead of AES-128
        ret, _, err = run_proc(RNP, ['-c', src, '--cipher', 'AES', '--password', 'password'])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*Warning, unsupported encryption algorithm: AES.*$')
        self.assertNotRegex(err, r'(?s)^.*Unsupported encryption algorithm: AES.*$')
        # Make sure AES-128 was used
        ret, out, _ = run_proc(RNP, ['--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Symmetric-key encrypted session key packet.*symmetric algorithm: 7 \(AES-128\).*$')
        remove_files(enc)
        # Encrypt file using the 3DES instead of tripledes
        ret, _, err = run_proc(RNP, ['-c', src, '--cipher', '3DES', '--password', 'password', "--allow-old-ciphers"])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*Warning, unsupported encryption algorithm: 3DES.*$')
        self.assertNotRegex(err, r'(?s)^.*Unsupported encryption algorithm: 3DES.*$')
        # Make sure 3DES was used
        ret, out, _ = run_proc(RNP, ['--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Symmetric-key encrypted session key packet.*symmetric algorithm: 2 \(TripleDES\).*$')
        remove_files(enc)
        if RNP_RIPEMD160:
            if RNP_CRYPTO_REFRESH:
                # For RFC9580 RIPEMD160 is disallowed.
                return
            # Use ripemd-160 hash instead of RIPEMD160
            ret, _, err = run_proc(RNP, ['-c', src, '--hash', 'ripemd-160', '--password', 'password'])
            self.assertEqual(ret, 0)
            self.assertNotRegex(err, r'(?s)^.*Unsupported hash algorithm: ripemd-160.*$')
            # Make sure RIPEMD160 was used
            ret, out, _ = run_proc(RNP, ['--list-packets', enc])
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*Symmetric-key encrypted session key packet.*s2k hash algorithm: 3 \(RIPEMD160\).*$')
            remove_files(enc)

    def test_core_dumps(self):
        CORE_DUMP = r'(?s)^.*warning: core dumps may be enabled, sensitive data may be leaked to disk.*$'
        NO_CORE_DUMP = r'(?s)^.*warning: --coredumps doesn\'t make sense on windows systems.*$'
        # Check rnpkeys for the message
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, CORE_DUMP)
        # Check rnp for the message
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--armor', '--password', 'password', '-c'], 'message')
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, CORE_DUMP)
        # Enable coredumps for rnpkeys
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--list-keys', '--coredumps'])
        self.assertEqual(ret, 0)
        if is_windows():
            self.assertNotRegex(err, CORE_DUMP)
            self.assertRegex(err, NO_CORE_DUMP)
        else:
            self.assertRegex(err, CORE_DUMP)
            self.assertNotRegex(err, NO_CORE_DUMP)
        # Enable coredumps for rnp
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--armor', '--password', 'password', '-c', '--coredumps'], 'message')
        self.assertEqual(ret, 0)
        if is_windows():
            self.assertNotRegex(err, CORE_DUMP)
            self.assertRegex(err, NO_CORE_DUMP)
        else:
            self.assertRegex(err, CORE_DUMP)
            self.assertNotRegex(err, NO_CORE_DUMP)

    def test_backend_version(self):
        BOTAN_BACKEND_VERSION = r'(?s)^.*.' \
            'Backend: Botan.*' \
            'Backend version: ([a-zA-Z\\.0-9]+).*$'
        OPENSSL_BACKEND_VERSION = r'(?s)^.*' \
            'Backend: (?:OpenSSL|LibreSSL).*' \
            'Backend version: ([a-zA-Z\\.0-9]+).*$'
        # Run without parameters and make sure it matches
        ret, out, _ = run_proc(RNP, [])
        self.assertNotEqual(ret, 0)
        match = re.match(BOTAN_BACKEND_VERSION, out) or re.match(OPENSSL_BACKEND_VERSION, out)
        self.assertTrue(match)
        # Run with version parameters
        ret, out, err = run_proc(RNP, ['--version'])
        self.assertEqual(ret, 0)
        match = re.match(BOTAN_BACKEND_VERSION, out)
        backend_prog = 'botan'
        if not match:
            match = re.match(OPENSSL_BACKEND_VERSION, out)
            backend_prog = 'openssl'
            openssl_root = os.getenv('RNP_TESTS_OPENSSL_ROOT')
        else:
            openssl_root = None
        self.assertTrue(match)
        # check there is no unexpected output
        self.assertNotRegex(err, r'(?is)^.*Unsupported.*$')
        self.assertNotRegex(err, r'(?is)^.*ossl_cipher_name.*$')
        self.assertNotRegex(err, r'(?is)^.*unknown.*$')

        # In case when there are several openssl or botan installations
        # testing environment is supposed to point to the right one
        # through RNP_TESTS_OPENSSL_ROOT or RNP_TESTS_BOTAN_ROOT environment variable
        if is_windows():
            backend_prog += '.exe'
        if openssl_root is not None:
            search_dirs = [openssl_root + '/bin']
        else:
            # Check for the botan binary next to the installation rnp was built
            # with, so a different botan binary in PATH does not fail the check
            search_dirs = [os.getenv('PATH')]
            botan_root = os.getenv('RNP_TESTS_BOTAN_ROOT')
            if botan_root is not None:
                search_dirs.insert(0, botan_root + '/bin')
        # Distro packages install botan2 and botan3 as separate binaries
        # (botan2, botan3); the plain `botan` symlink may point at either.
        # The binary with the major version rnp was built with is preferred.
        backend_major = match.group(1).split('.')[0] if backend_prog == 'botan' else None
        backend_prog_ext = find_backend_prog(backend_prog, backend_major, search_dirs)

        if backend_prog_ext is None:
            return
        ret, out, _ = run_proc(backend_prog_ext, ['version'])
        self.assertEqual(ret, 0)
        self.assertIn(match.group(1), out)

    def test_help_message(self):
        # rnp help message
        # short -h option
        ret, out, _ = run_proc(RNP, ['-h'])
        self.assertEqual(ret, 0)
        short_h = out
        # long --help option
        ret, out, _ = run_proc(RNP, ['--help'])
        self.assertEqual(ret, 0)
        long_h = out
        self.assertEqual(short_h, long_h)
        # rnpkeys help message
        # short -h option
        ret, out, _ = run_proc(RNPK, ['-h'])
        self.assertEqual(ret, 0)
        short_h = out
        # long --help options
        ret, out, _ = run_proc(RNPK, ['--help'])
        self.assertEqual(ret, 0)
        long_h = out
        self.assertEqual(short_h, long_h)

    def test_wrong_mpi_bit_count(self):
        WRONG_MPI_BITS = r'(?s)^.*Warning! Wrong mpi bit count: got [0-9]+, but actual is [0-9]+.*$'
        # Make sure message is not displayed on normal keys
        ret, _, err = run_proc(RNP, ['--list-packets', data_path(PUBRING_1)])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, WRONG_MPI_BITS)
        # Make sure message is displayed on wrong mpi
        ret, _, err = run_proc(RNP, ['--list-packets', data_path('test_key_edge_cases/alice-wrong-mpi-bit-count.pgp')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, WRONG_MPI_BITS)

    def test_key_wrong_lbits(self):
        # v4 self-signatures with wrong left 16 bits but valid material, see #2191
        kdir = os.path.join(WORKDIR, '.rnp-lbits')
        os.makedirs(kdir, exist_ok=True)
        try:
            ret, _, _ = run_proc(RNPK, ['--homedir', kdir, '--import', data_path('test_key_edge_cases/key-wrong-lbits-0001.asc')])
            self.assertEqual(ret, 0)
            ret, out, _ = run_proc(RNPK, ['--homedir', kdir, '--list-keys', '--with-sigs'])
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*pub\s+RSA 2048.*\[SC\].*created 2016-01-03.*Paul Wouters.*sub\s+RSA 2048.*\[E\].*created 2016-01-03.*$')
            self.assertNotRegex(out, r'(?s)^.*(\[INVALID\]|\[invalid\]).*$')
        finally:
            shutil.rmtree(kdir, ignore_errors=True)

    def test_eddsa_small_x(self):
        os.rename(RNPDIR, RNPDIR + '-old')
        os.environ['HOME'] = WORKDIR
        try:
            self.assertFalse(os.path.isdir(RNPDIR), '.rnp directory should not exists')
            src, sig, ver = reg_workfiles('source', '.txt', EXT_PGP, '.dec')
            random_text(src, 2000)
            # load just public key and verify pre-signed message
            ret, _, _ = run_proc(RNPK, ['--import', data_path('test_key_edge_cases/key-eddsa-small-x-pub.asc')])
            self.assertEqual(ret, 0)
            ret, _, err = run_proc(RNP, ['--verify', data_path('test_messages/message.txt.sign-small-eddsa-x')])
            self.assertEqual(ret, 0)
            self.assertRegex(err, r'(?s)^.*Good signature made .*using EdDSA key 7bc55b9bdce36e18.*$')
            # load secret key and sign message
            ret, out, _ = run_proc(RNPK, ['--import', data_path('test_key_edge_cases/key-eddsa-small-x-sec.asc')])
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*sec.*255/EdDSA.*7bc55b9bdce36e18.*eddsa_small_x.*ssb.*c6c35ea115368a0b.*$')
            ret, _, _ = run_proc(RNP, ['--password', PASSWORD, '--sign', src, '--output', sig])
            self.assertEqual(ret, 0)
            # verify back
            ret, _, err = run_proc(RNP, ['--verify', sig, '--output', ver])
            self.assertEqual(ret, 0)
            self.assertEqual(file_text(src), file_text(ver))
            self.assertRegex(err, r'(?s)^.*Good signature made .*using EdDSA key 7bc55b9bdce36e18.*$')
            # verify back with GnuPG
            os.remove(ver)
            gpg_import_pubring(data_path('test_key_edge_cases/key-eddsa-small-x-pub.asc'))
            gpg_verify_file(sig, ver, 'eddsa_small_x')
        finally:
            shutil.rmtree(RNPDIR, ignore_errors=True)
            os.rename(RNPDIR + '-old', RNPDIR)

    def test_cv25519_bit_fix(self):
        RE_NOT_25519 = r'(?s)^.*Error: specified key is not Curve25519 ECDH subkey.*$'
        # Import and tweak non-protected secret key
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_25519_NOTWEAK_SEC)])
        self.assertEqual(ret, 0)
        # Check some --edit-key invalid options combinations
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*You need to specify a key or subkey to edit.*$')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '3176fc1486aa2528'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*You should specify one of the editing options for --edit-key.*$')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--check-cv25519-bits'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*You need to specify a key or subkey to edit.*$')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--check-cv25519-bits', 'key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Secret keys matching \'key\' not found.*$')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--check-cv25519-bits', 'eddsa-25519-non-tweaked'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, RE_NOT_25519)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--check-cv25519-bits', '3176fc1486aa2528'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, RE_NOT_25519)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--edit-key', '--check-cv25519-bits', '950ee0cd34613dba'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Warning: Cv25519 key bits need fixing.*$')
        # Tweak bits
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--fix-cv25519-bits', '3176fc1486aa2528'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, RE_NOT_25519)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--edit-key', '--fix-cv25519-bits', '950ee0cd34613dba'])
        self.assertEqual(ret, 0)
        # Make sure bits are correctly tweaked and key may be used to decrypt and imported to GnuPG
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--edit-key', '--check-cv25519-bits', '950ee0cd34613dba'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Cv25519 key bits are set correctly and do not require fixing.*$')
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '-d', data_path(MSG_ES_25519)])
        self.assertEqual(ret, 0)
        if not GPG_BROKEN_ECDH_IMPORT:
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', os.path.join(RNPDIR, SECRING)])
            self.assertEqual(ret, 0)
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '-d', data_path(MSG_ES_25519)])
            self.assertEqual(ret, 0)
            # Remove key
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--yes', '--delete-secret-key', 'dde0ee539c017d2bd3f604a53176fc1486aa2528'])
            self.assertEqual(ret, 0)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', '--force', 'dde0ee539c017d2bd3f604a53176fc1486aa2528'])
        self.assertEqual(ret, 0)
        # Make sure protected secret key works the same way
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_edge_cases/key-25519-non-tweaked-sec-prot.asc')])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', 'wrong', '--edit-key', '--check-cv25519-bits', '950ee0cd34613dba'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Error: failed to unlock key. Did you specify valid password\\?.*$')
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', 'password', '--notty', '--edit-key', '--check-cv25519-bits', '950ee0cd34613dba'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Warning: Cv25519 key bits need fixing.*$')
        # Tweak bits
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--password', 'wrong', '--edit-key', '--fix-cv25519-bits', '950ee0cd34613dba'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Error: failed to unlock key. Did you specify valid password\\?.*$')
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--password', 'password', '--edit-key', '--fix-cv25519-bits', '950ee0cd34613dba'])
        self.assertEqual(ret, 0)
        # Make sure key is protected with the same options
        ret, out, _ = run_proc(RNP, ['--list-packets', os.path.join(RNPDIR, SECRING)])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Secret subkey packet.*254.*AES-256.*3.*SHA256.*58720256.*0x950ee0cd34613dba.*$')
        # Make sure bits are correctly tweaked and key may be used to decrypt and imported to GnuPG
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--password', 'password', '--edit-key', '--check-cv25519-bits', '950ee0cd34613dba'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Cv25519 key bits are set correctly and do not require fixing.*$')
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', 'password', '-d', data_path(MSG_ES_25519)])
        self.assertEqual(ret, 0)
        # Remove already existing key and import tweaked one again to make sure it works with GnuPG
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--yes', '--delete-secret-key', 'dde0ee539c017d2bd3f604a53176fc1486aa2528'])
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--batch', '--passphrase', 'password', '--import', os.path.join(RNPDIR, SECRING)])
        self.assertEqual(ret, 0)
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, GPG_LOOPBACK, '--batch', '--passphrase', 'password',
                                   '--trust-model', 'always', '-d', data_path(MSG_ES_25519)])
        self.assertEqual(ret, 0)
        # Remove key
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--yes', '--delete-secret-key', 'dde0ee539c017d2bd3f604a53176fc1486aa2528'])
        self.assertEqual(ret, 0)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', '--force', 'dde0ee539c017d2bd3f604a53176fc1486aa2528'])
        self.assertEqual(ret, 0)

    def test_aead_last_chunk_zero_length(self):
        # Cover case with last AEAD chunk of the zero size
        os.rename(RNPDIR, RNPDIR + '-old')
        os.mkdir(RNPDIR)
        try:
            dec, enc = reg_workfiles('cleartext', '.dec', '.enc')
            srctxt = data_path('test_messages/message.aead-last-zero-chunk.txt')
            srceax = data_path('test_messages/message.aead-last-zero-chunk.enc')
            srcocb = data_path('test_messages/message.aead-last-zero-chunk.enc-ocb')
            eax_size = os.path.getsize(srceax)
            ocb_size = os.path.getsize(srcocb)
            self.assertEqual(eax_size - 1, ocb_size)
            # Import Alice's key
            ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_ALICE_SUB_SEC)])
            self.assertEqual(ret, 0)
            # Decrypt already existing file
            if RNP_AEAD_EAX and RNP_BRAINPOOL:
                ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '-d', srceax, '--output', dec])
                self.assertEqual(ret, 0)
                self.assertEqual(file_text(srctxt), file_text(dec))
                os.remove(dec)
            if RNP_AEAD_OCB and RNP_BRAINPOOL:
                ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '-d', srcocb, '--output', dec])
                self.assertEqual(ret, 0)
                self.assertEqual(file_text(srctxt), file_text(dec))
                os.remove(dec)
            # Decrypt with gnupg
            if GPG_AEAD and GPG_BRAINPOOL:
                ret, _, _ = run_proc(GPG, ['--batch', '--passphrase', PASSWORD, '--homedir',
                                           GPGHOME, '--import', data_path(KEY_ALICE_SUB_SEC)])
                self.assertEqual(ret, 0, GPG_IMPORT_FAILED)
                if GPG_AEAD_EAX:
                    gpg_decrypt_file(srceax, dec, PASSWORD)
                    self.assertEqual(file_text(srctxt), file_text(dec))
                    os.remove(dec)
                if GPG_AEAD_OCB:
                    gpg_decrypt_file(srcocb, dec, PASSWORD)
                    self.assertEqual(file_text(srctxt), file_text(dec))
                    os.remove(dec)
            if RNP_AEAD_EAX and RNP_BRAINPOOL:
                # Encrypt with RNP
                ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '-z', '0', '-r', 'alice', '--aead=eax',
                                           '--set-filename', 'cleartext-z0.txt', '--aead-chunk-bits=1', '-e', srctxt, '--output', enc])
                self.assertEqual(ret, 0)
                self.assertEqual(os.path.getsize(enc), eax_size)
                # Decrypt with RNP again
                ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '-d', enc, '--output', dec])
                self.assertEqual(file_text(srctxt), file_text(dec))
                os.remove(dec)
                if GPG_AEAD_EAX and GPG_BRAINPOOL:
                    # Decrypt with GnuPG
                    gpg_decrypt_file(enc, dec, PASSWORD)
                    self.assertEqual(file_text(srctxt), file_text(dec))
                os.remove(enc)
            if RNP_AEAD_OCB and RNP_BRAINPOOL:
                # Encrypt with RNP
                ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '-z', '0', '-r', 'alice', '--aead=ocb',
                                           '--set-filename', 'cleartext-z0.txt', '--aead-chunk-bits=1', '-e', srctxt, '--output', enc])
                self.assertEqual(ret, 0)
                self.assertEqual(os.path.getsize(enc), ocb_size)
                # Decrypt with RNP again
                ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '-d', enc, '--output', dec])
                self.assertEqual(file_text(srctxt), file_text(dec))
                os.remove(dec)
                if GPG_AEAD_OCB and GPG_BRAINPOOL:
                    # Decrypt with GnuPG
                    gpg_decrypt_file(enc, dec, PASSWORD)
                    self.assertEqual(file_text(srctxt), file_text(dec))
        finally:
            shutil.rmtree(RNPDIR, ignore_errors=True)
            os.rename(RNPDIR + '-old', RNPDIR)

    def test_text_sig_crcr(self):
        # Cover case with line ending with multiple CRs
        srcsig = data_path(MSG_SIG_CRCR)
        srctxt = data_path('test_messages/message.text-sig-crcr')
        # Verify with RNP
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', data_path(KEY_ALICE_SUB_PUB), '-v', srcsig])
        self.assertEqual(ret, 0)
        # Verify with GPG
        if GPG_BRAINPOOL:
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', data_path(KEY_ALICE_SUB_PUB)])
            self.assertEqual(ret, 0, GPG_IMPORT_FAILED)
            gpg_verify_detached(srctxt, srcsig, KEY_ALICE)

    def test_encrypted_password_wrong(self):
        # Test symmetric decryption with wrong password used
        srcenc = data_path('test_messages/message.enc-password')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', 'password1', '-d', srcenc])
        self.assertNotEqual(ret, 0)
        self.assertIn('Decryption failed', err)
        dec = os.path.join(WORKDIR, 'decrypted')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', 'password', '-d', srcenc, '--output', dec])
        self.assertEqual(ret, 0)
        remove_files(dec)

    def test_dump_decrypt_password(self):
        # Dump the contents of the password-encrypted packets
        src, enc = reg_workfiles('dumpdec', '.txt', '.gpg')
        random_text(src, 1000)
        rnp_encrypt_file_ex(src, enc, passwords=[PASSWORD])
        # Encrypted packet contents are not dumped without --decrypt
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', enc])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertNotIn('Decrypted contents:', out)
        self.assertNotIn('Literal data packet', out)
        params = ['--homedir', RNPDIR, '--password', PASSWORD, '--list-packets', '--decrypt', enc]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('Decrypted contents:', out)
        self.assertIn('Literal data packet', out)
        self.assertIn('data bytes: {}'.format(os.path.getsize(src)), out)
        # Option order should not matter: --decrypt given before --list-packets
        ret, out, _ = run_proc(
            RNP, ['--homedir', RNPDIR, '--decrypt', '--password', PASSWORD, '--list-packets', enc])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('Decrypted contents:', out)
        self.assertIn('data bytes: {}'.format(os.path.getsize(src)), out)
        remove_files(src, enc)

    def test_dump_decrypt_key(self):
        # Dump the contents of the public-key-encrypted packets
        src, enc = reg_workfiles('dumpdec', '.txt', '.pgp')
        random_text(src, 1000)
        rnp_encrypt_file_ex(src, enc, [KEY_ENCRYPT])
        params = ['--homedir', RNPDIR, '--password', PASSWORD, '--list-packets', '--decrypt', enc]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('Public-key encrypted session key packet', out)
        self.assertIn('Decrypted contents:', out)
        self.assertIn('Literal data packet', out)
        self.assertIn('data bytes: {}'.format(os.path.getsize(src)), out)
        # JSON output contains the decrypted packet sequence
        ret, out, _ = run_proc(RNP, params[:4] + ['--json'] + params[4:])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertRegex(
            out, r'(?s)^.*"tag.str":"Symmetric Encrypted and Integrity Protected Data".*'
                 r'"contents".*"tag.str":"Literal Data".*$')
        remove_files(src, enc)

    def test_dump_decrypt_nested(self):
        # Dump the contents of the nested-encrypted packets
        src, enc1, enc2 = reg_workfiles('dumpdec', '.txt', '.gpg', '.nested.pgp')
        random_text(src, 1000)
        rnp_encrypt_file_ex(src, enc1, passwords=[PASSWORD])
        # Encrypt the encrypted message once more, without the literal data packet,
        # so the decrypted contents contain the encrypted message itself
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--encrypt', '-r',
                  escape_regex(KEY_ENCRYPT), '--no-wrap', enc1, '--output', enc2])
        self.assertEqual(ret, 0, 'rnp encryption failed')
        params = ['--homedir', RNPDIR, '--password', PASSWORD, '--list-packets', '--decrypt', enc2]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertEqual(out.count('Decrypted contents:'), 2, 'both layers must be dumped')
        self.assertIn('Literal data packet', out)
        self.assertIn('data bytes: {}'.format(os.path.getsize(src)), out)
        # The same with the JSON output
        ret, out, _ = run_proc(RNP, params[:4] + ['--json'] + params[4:])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertGreaterEqual(out.count('"contents"'), 2, 'both layers must be dumped')
        self.assertIn('"tag.str":"Literal Data"', out)
        remove_files(src, enc1, enc2)

    def test_dump_decrypt_nested_strip_confidential(self):
        # Confidential values inside decrypted nested packets must be masked too
        MSG_SIGNED = data_path('test_messages/message-signed-rsae.txt.pgp')
        enc, = reg_workfiles('dumpdecstrip', '.pgp')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--encrypt', '-r', escape_regex(KEY_ENCRYPT),
                  '--no-wrap', MSG_SIGNED, '--output', enc])
        self.assertEqual(ret, 0, 'rnp encryption failed: ' + err)
        secrets = ['cd4e184c0db4f372', 'd4d641aae55d758399b7bff6cd4e184c0db4f372']
        params = ['--homedir', RNPDIR, '--password', PASSWORD, '--list-packets',
                  '--decrypt', '--strip-confidential', enc]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('Decrypted contents:', out)
        self.assertIn('Signature packet', out)
        for secret in secrets:
            self.assertNotIn(secret, out)
        self.assertRegex(out, r'signing key id: hidden-keyid-')
        self.assertRegex(out, r'issuer fingerprint: hidden-fingerprint-')
        ret, out, _ = run_proc(RNP, params[:4] + ['--json'] + params[4:])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('"contents"', out)
        self.assertIn('"tag.str":"Signature"', out)
        for secret in secrets:
            self.assertNotIn(secret, out)
        self.assertRegex(out, r'"signer":"hidden-keyid-')
        self.assertRegex(out, r'"fingerprint":"hidden-fingerprint-')
        remove_files(enc)

    def test_dump_decrypt_aead(self):
        # Dump the contents of the AEAD-encrypted packets
        if not RNP_AEAD_OCB:
            self.skipTest("OCB is not supported")
        src, enc = reg_workfiles('dumpdec', '.txt', '.pgp')
        random_text(src, 1000)
        rnp_encrypt_file_ex(src, enc, passwords=[PASSWORD], aead=('OCB',))
        params = ['--homedir', RNPDIR, '--password', PASSWORD, '--list-packets', '--decrypt', enc]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('AEAD-encrypted data packet', out)
        self.assertIn('Decrypted contents:', out)
        self.assertIn('data bytes: {}'.format(os.path.getsize(src)), out)
        remove_files(src, enc)

    def test_dump_decrypt_wrong_password(self):
        # Wrong password degrades to the header-only dump
        srcenc = data_path('test_messages/message.enc-password')
        params = ['--homedir', RNPDIR, '--password', 'wrongpassword', '--list-packets', '--decrypt',
                  srcenc]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertNotIn('Decrypted contents:', out)
        self.assertIn(':failed to decrypt packet, dumping it without contents', out)
        # Encrypted to the unknown key: no secret key available, dumped as usual
        params = ['--homedir', RNPDIR2, '--password', 'wrongpassword', '--list-packets', '--decrypt',
                  data_path('test_messages/message.txt.enc-3key-2p')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertNotIn('Decrypted contents:', out)
        self.assertIn(':failed to decrypt packet, dumping it without contents', out)
        # Unprotected SED packet is refused by default and dumped without contents
        params = ['--homedir', RNPDIR, '--password', PASSWORD, '--list-packets', '--decrypt',
                  data_path('test_messages/message.txt.enc-no-mdc')]
        ret, out, _ = run_proc(RNP, params)
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertNotIn('Decrypted contents:', out)
        self.assertIn(':failed to decrypt packet, dumping it without contents', out)

    def test_numtries_password_attempts(self):
        # --numtries limits the number of passwords read for a symmetric decryption
        src, enc, dec = reg_workfiles('numtries', '.txt', '.pgp', '.dec')
        random_text(src, 1000)
        rnp_encrypt_file_ex(src, enc, passwords=[PASSWORD])

        def decrypt(passwords, extra):
            pr, pw = os.pipe()
            with os.fdopen(pw, 'w') as fw:
                fw.write('\n'.join(passwords) + '\n')
            os.set_inheritable(pr, True)
            ret, out, err = run_proc(
                RNP, ['--homedir', RNPDIR, '--pass-fd', str(pr)] + extra +
                ['--decrypt', enc, '--output', dec])
            os.close(pr)
            return ret, out, err

        ret, out, err = decrypt(['wrong', PASSWORD], ['--numtries', '2'])
        self.assertEqual(ret, 0, 'rnp decryption failed: ' + err)
        self.assertEqual(file_text(src), file_text(dec))
        remove_files(dec)
        ret, out, err = decrypt(['wrong'], ['--numtries', '1'])
        self.assertNotEqual(ret, 0)
        ret, out, err = decrypt(['wrong'] * 4 + [PASSWORD], ['--numtries', 'unlimited'])
        self.assertEqual(ret, 0, 'rnp decryption failed: ' + err)
        self.assertEqual(file_text(src), file_text(dec))
        remove_files(src, enc, dec)

    def test_dump_secret_key_fields(self):
        # Cleartext secret key: secret fields are shown without --decrypt
        clear = data_path('test_stream_key_load/eddsa-00-sec.pgp')
        ret, out, _ = run_proc(RNP, ['--list-packets', clear])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('secret key fields:', out)
        self.assertRegex(out, r'ecc x: \d+ bits')
        ret, out, _ = run_proc(RNP, ['--list-packets', '--json', clear])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        jso = json.loads(out)
        self.assertIn('x.bits', jso[0]['material']['secret material'])
        # Protected secret key: fields require --decrypt and a password
        sec = data_path('keyrings/1/secring.gpg')
        ret, out, _ = run_proc(RNP, ['--list-packets', sec])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertNotIn('secret key fields:', out)
        ret, out, _ = run_proc(
            RNP, ['--password', 'wrongpassword', '--list-packets', '--decrypt', sec])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertNotIn('secret key fields:', out)
        ret, out, _ = run_proc(
            RNP, ['--password', PASSWORD, '--list-packets', '--decrypt', '--mpi', sec])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        self.assertIn('secret key fields:', out)
        self.assertRegex(out, r'rsa d: \d+ bits, [0-9a-f]+')
        ret, out, _ = run_proc(
            RNP, ['--password', PASSWORD, '--list-packets', '--decrypt', '--json', sec])
        self.assertEqual(ret, 0, PKT_LIST_FAILED)
        jso = json.loads(out)
        self.assertIn('d.bits', jso[0]['material']['secret material'])

    def test_clearsign_long_lines(self):
        # Cover case with cleartext signed file with long lines and filesize > 32k (buffer size)
        [sig] = reg_workfiles('cleartext', '.sig')
        srctxt = data_path('test_messages/message.4k-long-lines')
        srcsig = data_path('test_messages/message.4k-long-lines.asc')
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        seckey = data_path(KEY_ALICE_SUB_SEC)
        # Verify already existing file
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', srcsig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*73edcc9119afc8e2dbbdcde50451409669ffde3c.*')
        # Verify with gnupg
        if GPG_BRAINPOOL:
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', pubkey])
            self.assertEqual(ret, 0, GPG_IMPORT_FAILED)
            gpg_verify_cleartext(srcsig, KEY_ALICE)
        # Sign again with RNP
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD, '--clearsign', srctxt, '--output', sig])
        self.assertEqual(ret, 0)
        # Verify with RNP again
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*73edcc9119afc8e2dbbdcde50451409669ffde3c.*')
        # Verify with gnupg again
        if GPG_BRAINPOOL:
            gpg_verify_cleartext(sig, KEY_ALICE)

    def test_sign_text_mode(self):
        src, sig, sigbin = reg_workfiles('textsig', '.txt', '.txt.sig', '.txt.sig.bin')
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        seckey = data_path(KEY_ALICE_SUB_SEC)
        with open(src, 'wb') as f:
            f.write(b'Hello world\r\n')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--detach', '--text', src, '--output', sig])
        self.assertEqual(ret, 0, err)
        ret, out, _ = run_proc(RNP, ['--list-packets', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*type: 1 \(Signature of a canonical text document\).*$')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sig,
                  '--source', src])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        # without --text the detached signature remains binary (type 0)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--detach', src, '--output', sigbin])
        self.assertEqual(ret, 0, err)
        ret, out, _ = run_proc(RNP, ['--list-packets', sigbin])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*type: 0 \(Signature of a binary document\).*$')

        # canonical text canonicalizes line endings: sign LF, verify CRLF/mixed
        srclf, siglf, srccrlf, srcmixed, srcbad = reg_workfiles(
            'textsig', '.lf', '.lf.sig', '.crlf', '.mixed', '.bad')
        with open(srclf, 'wb') as f:
            f.write(b'line one\nline two\n')
        with open(srccrlf, 'wb') as f:
            f.write(b'line one\r\nline two\r\n')
        with open(srcmixed, 'wb') as f:
            f.write(b'line one\r\nline two\n')
        with open(srcbad, 'wb') as f:
            f.write(b'line one\r\nline two changed\n')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--detach', '--text', srclf, '--output', siglf])
        self.assertEqual(ret, 0, err)
        for path in (srclf, srccrlf, srcmixed):
            ret, _, err = run_proc(
                RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', siglf,
                      '--source', path])
            self.assertEqual(ret, 0, err)
            self.assertIn('Good signature made', err)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', siglf,
                  '--source', srcbad])
        self.assertNotEqual(ret, 0)
        # input without a trailing newline is signed and verified as is
        srclast, siglast = reg_workfiles('textsig', '.last', '.last.sig')
        with open(srclast, 'wb') as f:
            f.write(b'no trailing newline')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--detach', '--text', srclast, '--output', siglast])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', siglast,
                  '--source', srclast])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        # repeated CRs before LF and a trailing CR at EOF are content (#2771)
        srccr2, srccr1, sigcr2, sigcr1 = reg_workfiles(
            'textsig', '.cr2', '.cr1', '.cr2.sig', '.cr1.sig')
        with open(srccr2, 'wb') as f:
            f.write(b'a\r\r\na')
        with open(srccr1, 'wb') as f:
            f.write(b'a\r\na')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--detach', '--text', srccr2, '--output', sigcr2])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigcr2,
                  '--source', srccr2])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        ret, _, _ = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigcr2,
                  '--source', srccr1])
        self.assertNotEqual(ret, 0)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--detach', '--text', srccr1, '--output', sigcr1])
        self.assertEqual(ret, 0, err)
        ret, _, _ = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigcr1,
                  '--source', srccr2])
        self.assertNotEqual(ret, 0)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigcr1,
                  '--source', srccr1])
        self.assertEqual(ret, 0, err)
        srctrail, srctrail0, sigtrail = reg_workfiles(
            'textsig', '.trailcr', '.trailcr0', '.trailcr.sig')
        with open(srctrail, 'wb') as f:
            f.write(b'abc\r')
        with open(srctrail0, 'wb') as f:
            f.write(b'abc')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--detach', '--text', srctrail, '--output', sigtrail])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigtrail,
                  '--source', srctrail])
        self.assertEqual(ret, 0, err)
        ret, _, _ = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigtrail,
                  '--source', srctrail0])
        self.assertNotEqual(ret, 0)
        # attached text signing emits a type 1 onepass/signature and a text literal
        sigatt, outatt = reg_workfiles('textsig', '.att', '.att.out')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--text', src, '--output', sigatt])
        self.assertEqual(ret, 0, err)
        ret, out, _ = run_proc(RNP, ['--list-packets', sigatt])
        self.assertEqual(ret, 0)
        self.assertRegex(
            out,
            r'(?s)^.*One-pass signature packet.*signature type: 1 '
            r'\(Signature of a canonical text document\).*$')
        self.assertIn("data format: 'u'", out)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigatt,
                  '--output', outatt])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        compare_files(src, outatt, 'attached text signature output mismatch')
        # attached text signature preserves repeated CRs in the signed text
        srcattcr, sigattcr, outattcr = reg_workfiles(
            'textsig', '.attcr', '.attcr.sig', '.attcr.out')
        with open(srcattcr, 'wb') as f:
            f.write(b'a\r\r\na')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', '--text', srcattcr, '--output', sigattcr])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '--verify', sigattcr,
                  '--output', outattcr])
        self.assertEqual(ret, 0, err)
        self.assertEqual(read_file_bytes(outattcr), b'a\r\r\na')
        # --text is applied when signing with encryption
        sigenc, outenc = reg_workfiles('textsig', '.enc', '.enc.out')
        recdir = os.path.join(WORKDIR, 'textsig-recdir')
        os.mkdir(recdir, 0o700)
        # alice-sub's encryption subkey is on brainpoolP256r1, which builds
        # without brainpool support (a system OpenSSL 1.1.1, for example)
        # cannot encrypt to; key0 has RSA subkeys on every backend
        ret, _, err = run_proc(RNPK, ['--homedir', recdir, '--import',
                                      data_path(SECRING_1)])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(
            RNP, ['--homedir', recdir, '--password', PASSWORD, '--sign', '--encrypt',
                  '--text', '--userid', 'key0-uid0', '--recipient', 'key0-uid0',
                  src, '--output', sigenc])
        self.assertEqual(ret, 0, err)
        ret, out, _ = run_proc(
            RNP, ['--homedir', recdir, '--password', PASSWORD, '--list-packets',
                  '--decrypt', sigenc])
        self.assertEqual(ret, 0)
        self.assertRegex(
            out,
            r'(?s)^.*signature type: 1 \(Signature of a canonical text document\).*$')
        self.assertIn("data format: 'u'", out)
        ret, _, err = run_proc(
            RNP, ['--homedir', recdir, '--password', PASSWORD, '--decrypt', sigenc,
                  '--output', outenc])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        compare_files(src, outenc, 'encrypted text signature output mismatch')
        # encrypted text signature preserves repeated CRs in the signed text
        sigenc_cr, outenc_cr = reg_workfiles('textsig', '.enccr', '.enccr.out')
        ret, _, err = run_proc(
            RNP, ['--homedir', recdir, '--password', PASSWORD, '--sign', '--encrypt',
                  '--text', '--userid', 'key0-uid0', '--recipient', 'key0-uid0',
                  srcattcr, '--output', sigenc_cr])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(
            RNP, ['--homedir', recdir, '--password', PASSWORD, '--decrypt', sigenc_cr,
                  '--output', outenc_cr])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        self.assertEqual(read_file_bytes(outenc_cr), b'a\r\r\na')

    def test_verify_embedded_signature_extension_notice(self):
        # issue #1204: verifying a .sig file that carries embedded signed data
        # must say that the signature is not detached
        src, sig, inline = reg_workfiles('sigext', '.txt', '.txt.sig', '.txt.embedded')
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        seckey = data_path(KEY_ALICE_SUB_SEC)
        with open(src, 'wb') as f:
            f.write(b'embedded signature test\n')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--sign', src, '--output', sig])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        self.assertIn('contains embedded signed data; the signature is not detached', err)
        # a file without the .sig extension gets no notice
        os.rename(sig, inline)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', inline])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        self.assertNotIn('not detached', err)

    def test_clearsign_stray_cr(self):
        # Stray carriage returns in the line endings of the header region
        # (data round-tripped through windows text mode) must not break the
        # verification: the signed text itself is not touched by them
        srcsig = data_path('test_messages/message.4k-long-lines.asc')
        dmg = reg_workfiles('cleartext-stray-cr', '.asc')[0]
        with open(srcsig, 'rb') as f:
            head, _, rest = f.read().partition(b'\r\n\r\n')
        with open(dmg, 'wb') as f:
            f.write(head.replace(b'\r\n', b'\r\r\n') + b'\r\r\n\r\r\n' + rest)
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', dmg])
        self.assertEqual(ret, 0)
        self.assertIn('Good signature made', err)

    def test_clearsign_lf(self):
        # The cleartext signature frame uses LF line endings, like GnuPG. The
        # signed text is written out as-is, so sign a copy of the fixture which
        # has LF line endings: a Windows checkout has CRLF ones, and those would
        # be legitimately passed through to the output.
        sig, src = reg_workfiles('cleartext-lf', '.sig', '.txt')
        with open(data_path('test_messages/message.4k-long-lines'), 'rb') as f:
            text = f.read().replace(b'\r\n', b'\n')
        with open(src, 'wb') as f:
            f.write(text)
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        seckey = data_path(KEY_ALICE_SUB_SEC)
        ret, _, _ = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--clearsign', src, '--output', sig])
        self.assertEqual(ret, 0)
        self.assertNotIn(b'\r', open(sig, 'rb').read())
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertIn('Good signature made', err)

    def test_clearsign_crlf(self):
        # Issue #1298: with a CRLF input the frame is still LF-only, while the signed
        # text keeps the CRLF line endings of the input, so the line endings are mixed
        src, sig, sig2 = reg_workfiles('cleartext-crlf', '.txt', '.sig', '.sig2')
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        seckey = data_path(KEY_ALICE_SUB_SEC)
        text = b'Line one of the message.\r\nLine two of the message.\r\n'
        with open(src, 'wb') as f:
            f.write(text)
        # Sign with RNP
        ret, _, _ = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--clearsign', src, '--output', sig])
        self.assertEqual(ret, 0)
        with open(sig, 'rb') as f:
            lines = f.read().splitlines(keepends=True)
        # The frame around the signed text uses LF line endings only
        self.assertEqual(lines[0], b'-----BEGIN PGP SIGNED MESSAGE-----\n')
        self.assertRegex(lines[1], rb'^Hash: [A-Z0-9]+\n$')
        self.assertEqual(lines[2], b'\n')
        # The signed text keeps the CRLF line endings of the input
        self.assertEqual(b''.join(lines[3:5]), text)
        # The frame between the text and the armor uses LF line endings as well
        self.assertEqual(lines[5], b'\n')
        self.assertEqual(lines[6], b'-----BEGIN PGP SIGNATURE-----\n')
        self.assertEqual(lines[-1], b'-----END PGP SIGNATURE-----\n')
        self.assertNotIn(b'\r', b''.join(lines[5:]))
        # Verify with RNP
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertIn('Good signature made', err)
        # Verify with GnuPG
        if GPG_BRAINPOOL:
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', pubkey])
            self.assertEqual(ret, 0, GPG_IMPORT_FAILED)
            gpg_verify_cleartext(sig, KEY_ALICE)
        # Round-trip: clearsign the produced file, which has the Hash header and the
        # CRLF signed text itself, and verify the result
        ret, _, _ = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--clearsign', sig, '--output', sig2])
        self.assertEqual(ret, 0)
        with open(sig2, 'rb') as f:
            nested = f.read()
        # The nested text is dash-escaped, and its line endings are kept as they were
        self.assertEqual(nested.splitlines(keepends=True)[0],
                         b'-----BEGIN PGP SIGNED MESSAGE-----\n')
        self.assertIn(b'- -----BEGIN PGP SIGNED MESSAGE-----\n', nested)
        self.assertIn(b'- -----END PGP SIGNATURE-----\n', nested)
        self.assertIn(text, nested)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', sig2])
        self.assertEqual(ret, 0)
        self.assertIn('Good signature made', err)
        if GPG_BRAINPOOL:
            gpg_verify_cleartext(sig2, KEY_ALICE)

    def test_clearsign_extra_cr(self):
        # Extra CRs are signed content in cleartext signatures, not part of
        # the line ending. A signature over "a\r\r\n" must not verify once
        # the extra CR is removed from the message body.
        src, sig, alt = reg_workfiles('cleartext-extra-cr', '.txt', '.sig', '.alt')
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        seckey = data_path(KEY_ALICE_SUB_SEC)
        with open(src, 'wb') as f:
            f.write(b'a\r\r\na')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                  '--clearsign', src, '--output', sig])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0, err)
        self.assertIn('Good signature made', err)
        with open(sig, 'rb') as f:
            raw = f.read()
        marker = b'a\r\r\na\n-----BEGIN PGP SIGNATURE-----'
        replacement = b'a\r\na\n-----BEGIN PGP SIGNATURE-----'
        self.assertIn(marker, raw)
        with open(alt, 'wb') as f:
            f.write(raw.replace(marker, replacement, 1))
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', alt])
        self.assertNotEqual(ret, 0)
        self.assertNotIn('Good signature made', err)

    def test_eddsa_sig_lead_zero(self):
        # Cover case with lead zeroes in EdDSA signature
        srcs = data_path('test_messages/eddsa-zero-s.txt.sig')
        srcr = data_path('test_messages/eddsa-zero-r.txt.sig')
        # Verify with RNP
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', data_path(KEY_ALICE_SUB_PUB), '-v', srcs])
        self.assertEqual(ret, 0)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', data_path(KEY_ALICE_SUB_PUB), '-v', srcr])
        self.assertEqual(ret, 0)
        # Verify with GPG
        if GPG_BRAINPOOL:
            [dst] = reg_workfiles('eddsa-zero', '.txt')
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', data_path(KEY_ALICE_SUB_PUB)])
            self.assertEqual(ret, 0, GPG_IMPORT_FAILED)
            gpg_verify_file(srcs, dst, KEY_ALICE)
            os.remove(dst)
            gpg_verify_file(srcr, dst, KEY_ALICE)

    def test_eddsa_seckey_lead_zero(self):
        # Load and use *unencrypted* EdDSA secret key with 2 leading zeroes
        seckey = data_path('test_stream_key_load/eddsa-00-sec.pgp')
        pubkey = data_path('test_stream_key_load/eddsa-00-pub.pgp')
        src, sig = reg_workfiles('source', '.txt', '.sig')
        random_text(src, 2000)

        # Sign with RNP
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '-s', src, '--output', sig])
        self.assertEqual(ret, 0)
        # Verify with RNP
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        # Verify with GnuPG
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', pubkey])
        ret, _, err = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--verify', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Signature made.*8BF2223370F61F8D965B.*Good signature from "eddsa-lead-zero".*$')

    def test_verify_detached_source(self):
        if not RNP_CAST5:
            self.skipTest("CAST5 is not supported")
        # Test --source parameter for the detached signature verification.
        src = data_path(MSG_TXT)
        sig = data_path(MSG_TXT + '.sig')
        sigasc = data_path(MSG_TXT + '.asc')
        keys = data_path(KEYRING_DIR_1)
        # Just verify
        ret, _, err = run_proc(RNP, ['--homedir', keys, '-v', sig])
        self.assertEqual(ret, 0)
        R_GOOD = r'(?s)^.*Good signature made.*e95a3cbf583aa80a2ccc53aa7bc6709b15c23a4a.*'
        self.assertRegex(err, R_GOOD)
        # Verify .asc
        ret, _, err = run_proc(RNP, ['--homedir', keys, '-v', sigasc])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD)
        # Do not provide source
        ret, _, err = run_proc(RNP, ['--homedir', keys, '-v', sig, '--source'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*rnp(|\.exe): option( .--source.|) requires an argument.*')
        # Verify by specifying the correct path
        ret, _, err = run_proc(RNP, ['--homedir', keys, '--source', src, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD)
        # Verify by specifying the incorrect path
        ret, _, err = run_proc(RNP, ['--homedir', keys, '--source', src + '.wrong', '-v', sig])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Failed to open source for detached signature verification.*')
        # Verify detached signature with non-asc/sig extension
        [csig] = reg_workfiles('message', '.dat')
        shutil.copy(sig, csig)
        ret, _, err = run_proc(RNP, ['--homedir', keys, '-v', csig])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Unsupported detached signature extension. Use --source to override.*')
        # Verify by reading data from stdin
        srcdata = ""
        with open(src, "rb") as srcf:
            srcdata = srcf.read().decode('utf-8')
        ret, _, err = run_proc(RNP, ['--homedir', keys, '--source', '-', '-v', csig], srcdata)
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD)
        # Verify by reading data from env
        os.environ["SIGNED_DATA"] = srcdata
        ret, _, err = run_proc(RNP, ['--homedir', keys, '--source', 'env:SIGNED_DATA', '-v', csig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD)
        del os.environ["SIGNED_DATA"]
        # Attempt to verify by specifying bot sig and data from stdin
        sigtext = file_text(sigasc)
        ret, _, err = run_proc(RNP, ['--homedir', keys, '--source', '-', '-v'], sigtext)
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Detached signature and signed source cannot be both stdin.*')

    def test_onepass_edge_cases(self):
        key = data_path('test_key_validity/alice-pub.asc')
        onepass22 = data_path('test_messages/message.txt.signed-2-2-onepass-v10')
        # Verify one-pass which doesn't match the signature - different keyid
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.signed-wrong-onepass')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Warning: signature doesn\'t match one-pass.*Good signature made.*0451409669ffde3c.*')
        # Verify one-pass with unknown hash algorithm
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.signed-unknown-onepass-hash')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Failed to create hash 136 for onepass 0.*')
        # Verify one-pass with hash algorithm which doesn't match sig's one
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.signed-wrong-onepass-hash')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*failed to get hash context.*BAD signature.*0451409669ffde3c.*')
        # Extra one-pass without the corresponding signature
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.signed-2-onepass')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Warning: premature end of signatures.*Good signature made.*0451409669ffde3c.*')
        # Two one-passes and two equal signatures
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.signed-2-2-onepass')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*0451409669ffde3c.*Good signature made.*0451409669ffde3c.*')
        # Two one-passes and two sigs, but first one-pass is of unknown version:
        # the skipped one-pass's signature is consumed as well, so the stream
        # has no unexpected trailing data and both signatures verify
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', onepass22])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong packet version.*Good signature made.*0451409669ffde3c.*Good signature made.*0451409669ffde3c.*')
        # Dump it as well
        ret, out, err = run_proc(RNP, ['--list-packets', onepass22])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong packet version.*failed to process packet.*')
        self.assertRegex(out, r'(?s)^.*:off 0: packet header 0xc40d.*:off 15: packet header 0xc40d.*One-pass signature packet.*')
        # Dump it in JSON
        ret, out, err = run_proc(RNP, ['--list-packets', '--json', onepass22])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*wrong packet version.*failed to process packet.*')
        self.assertRegex(out, r'(?s)^.*"offset":0.*"tag":4.*"offset":15.*"tag":4.*"version":3.*"nested":true.*')
        # Two one-passes and sig of the unknown version
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.signed-2-2-sig-v10')])
        self.assertEqual(ret, 1)
        R_VER_10 = r'(?s)^.*unknown signature version: 10.*failed to parse signature.*UNKNOWN signature.*Good signature made.*0451409669ffde3c.*'
        R_1_UNK = r'(?s)^.*Signature verification failure: 1 unknown signature.*'
        self.assertRegex(err, R_VER_10)
        self.assertRegex(err, R_1_UNK)
        # Two one-passes and sig of the unknown version (second)
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.signed-2-2-sig-v10-2')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*unknown signature version: 10.*failed to parse signature.*Good signature made.*0451409669ffde3c.*UNKNOWN signature.*')
        self.assertRegex(err, R_1_UNK)
        # 2 detached signatures, first is of version 10
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.2sigs'), '--source', data_path(MSG_TXT)])
        self.assertEqual(ret, 1)
        self.assertRegex(err, R_VER_10)
        self.assertRegex(err, R_1_UNK)
        # 2 detached signatures, second is of version 10
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.2sigs-2'), '--source', data_path(MSG_TXT)])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*unknown signature version: 10.*failed to parse signature.*Good signature made.*0451409669ffde3c.*UNKNOWN signature.*')
        self.assertRegex(err, R_1_UNK)
        # Two cleartext signatures, first is of unknown version
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.clear-2-sigs')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, R_VER_10)
        self.assertRegex(err, R_1_UNK)
        # Two cleartext signatures, second is of unknown version
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-v', data_path('test_messages/message.txt.clear-2-sigs-2')])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*unknown signature version: 11.*failed to parse signature.*Good signature made.*0451409669ffde3c.*UNKNOWN signature.*')
        self.assertRegex(err, R_1_UNK)

    def test_pkesk_skesk_wrong_version(self):
        key = data_path('test_stream_key_load/ecc-p256-sec.asc')
        msg = data_path('test_messages/message.txt.pkesk-skesk-v10')
        msg2 = data_path('test_messages/message.txt.pkesk-skesk-v10-only')
        # Decrypt with secret key
        ret, out, err = run_proc(RNP, ['--keyfile', key, '--password', PASSWORD, '-d', msg])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*This is test message to be signed, and/or encrypted, cleartext signed and detached signed.*')
        self.assertRegex(err, r'(?s)^.*wrong packet version.*Failed to parse PKESK, skipping.*wrong packet version.*Failed to parse SKESK, skipping.*')
        # Decrypt with password
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '-d', msg])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*This is test message to be signed, and/or encrypted, cleartext signed and detached signed.*')
        self.assertRegex(err, r'(?s)^.*wrong packet version.*Failed to parse PKESK, skipping.*wrong packet version.*Failed to parse SKESK, skipping.*')
        # Attempt to decrypt message with only invalid PKESK/SKESK
        ret, _, err = run_proc(RNP, ['--keyfile', key, '--password', PASSWORD, '-d', msg2])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*wrong packet version.*Failed to parse PKESK, skipping.*wrong packet version.*Failed to parse SKESK, skipping.*failed to obtain decrypting key or password.*')

    def test_ext_adding_stripping(self):
        # Check whether rnp correctly strip .pgp/.gpg/.asc extension
        seckey = data_path('test_stream_key_load/ecc-p256-sec.asc')
        pubkey = data_path('test_stream_key_load/ecc-p256-pub.asc')
        src, src2, asc, pgp, gpg, some = reg_workfiles('cleartext', '.txt', '.txt2', '.txt.asc', '.txt.pgp', '.txt.gpg', '.txt.some')
        with open(src, 'w+') as f:
            f.write('Hello world')
        # Encrypt with binary output
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-e', src])
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(pgp))
        # Decrypt binary output, it must be put in cleartext.txt if it doesn't exists
        os.remove(src)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD, '-d', pgp])
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(src))
        # Decrypt binary output with the rename prompt
        ret, out, _ = run_proc(RNP, ['--keyfile', seckey, '--password', PASSWORD, '--notty', '-d', pgp], "n\n" + src2 + "\n")
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(src2))
        self.assertRegex(out, r'(?s)^.*File.*cleartext.txt.*already exists. Would you like to overwrite it.*Please enter the new filename:.*$')
        self.assertIn(src, out)
        self.assertTrue(os.path.isfile(src2))
        os.remove(src2)
        # Rename from .pgp to .gpg and try again
        os.remove(src)
        os.rename(pgp, gpg)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD, '-d', gpg])
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(src))
        # Rename from .pgp to .some and check that all is put in stdout
        os.rename(gpg, some)
        ret, out, _ = run_proc(RNP, ['--keyfile', seckey, '--password', PASSWORD, '--notty', '-d', some], "\n\n")
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^\s*Hello world\s*$')
        os.remove(some)
        # Encrypt with armored output
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-e', src, '--armor'])
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(asc))
        # Decrypt armored output, it must be put in cleartext.txt if it doesn't exists
        os.remove(src)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD, '-d', asc])
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(src))
        # Enarmor - must be put in .asc file
        os.remove(asc)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--enarmor=msg', src])
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(asc))
        # Dearmor asc - must be outputted to src
        os.remove(src)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--dearmor', asc])
        self.assertEqual(ret, 0)
        self.assertTrue(os.path.isfile(src))
        # Dearmor unknown extension - must be put to stdout
        os.rename(asc, some)
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--dearmor', some])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^\s*Hello world\s*$')

    def test_out_filename_matrix(self):
        # Output filename selection for the input names which are not a plain
        # "name.ext", see #933: only the last extension is appended or stripped.
        seckey = data_path('test_stream_key_load/ecc-p256-sec.asc')
        pubkey = data_path('test_stream_key_load/ecc-p256-pub.asc')
        # (input name, name rnp must write the encrypted output to, name rnp must write
        #  the decrypted output to)
        cases = [
            ('file.ext.ext.ext', 'file.ext.ext.ext.pgp', 'file.ext.ext.ext'),
            ('file.tar.gz', 'file.tar.gz.pgp', 'file.tar.gz'),
            # extensionless input: the extension is added, and stripped back off
            ('filename', 'filename.pgp', 'filename'),
            # dotfiles: the leading dot is not an extension, so it is preserved
            ('.config', '.config.pgp', '.config'),
            ('.config.txt', '.config.txt.pgp', '.config.txt'),
        ]
        for name, encname, decname in cases:
            src, enc, asc, gpg, some = reg_workfiles(name, '', '.pgp', '.asc', '.gpg', '.some')
            self.assertEqual(os.path.basename(enc), encname)
            self.assertEqual(os.path.basename(src), decname)
            with open(src, 'w+') as f:
                f.write('Hello world')

            # encryption appends the extension to the whole input name
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-e', src])
            self.assertEqual(ret, 0, 'rnp encryption failed for ' + src)
            self.assertTrue(os.path.isfile(enc), 'no encrypted output for ' + src)
            # decryption strips the last extension back off
            os.remove(src)
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey,
                                         '--password', PASSWORD, '-d', enc])
            self.assertEqual(ret, 0, 'rnp decryption failed for ' + enc)
            self.assertTrue(os.path.isfile(src), 'no decrypted output for ' + enc)
            compare_file(src, 'Hello world', DEC_DIFFERS)
            remove_files(enc)

            # the same with the armored output: .asc is stripped off as well
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-e', src,
                                         '--armor'])
            self.assertEqual(ret, 0, 'rnp armored encryption failed for ' + src)
            self.assertTrue(os.path.isfile(asc), 'no armored output for ' + src)
            os.remove(src)
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey,
                                         '--password', PASSWORD, '-d', asc])
            self.assertEqual(ret, 0, 'rnp armored decryption failed for ' + asc)
            self.assertTrue(os.path.isfile(src), 'no decrypted output for ' + asc)
            remove_files(asc)

            # .gpg is stripped off like .pgp and .asc
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-e', src,
                                         '--output', gpg])
            self.assertEqual(ret, 0, 'rnp encryption failed for ' + src)
            os.remove(src)
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey,
                                         '--password', PASSWORD, '-d', gpg])
            self.assertEqual(ret, 0, 'rnp decryption failed for ' + gpg)
            self.assertTrue(os.path.isfile(src), 'no decrypted output for ' + gpg)
            remove_files(gpg)

            # an output name which is not recognized goes to stdout instead
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', pubkey, '-e', src,
                                         '--output', some])
            self.assertEqual(ret, 0, 'rnp encryption failed for ' + src)
            os.remove(src)
            ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey,
                                         '--password', PASSWORD, '-d', some])
            self.assertEqual(ret, 0, 'rnp decryption failed for ' + some)
            self.assertFalse(os.path.isfile(src), 'unexpected output file for ' + some)
            remove_files(some, src)

        # enarmor/dearmor follow the same rules, including for the dotfiles
        # the .config and .config.txt paths are already registered by the loop above
        for name in ['.config', '.config.txt']:
            src = os.path.join(WORKDIR, name)
            asc = os.path.join(WORKDIR, name + '.asc')
            with open(src, 'w+') as f:
                f.write('Hello world')
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--enarmor=msg', src])
            self.assertEqual(ret, 0, 'rnp enarmor failed for ' + src)
            self.assertTrue(os.path.isfile(asc), 'no armored output for ' + src)
            os.remove(src)
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--dearmor', asc])
            self.assertEqual(ret, 0, 'rnp dearmor failed for ' + asc)
            self.assertTrue(os.path.isfile(src), 'no dearmored output for ' + asc)
            compare_file(src, 'Hello world', DEC_DIFFERS)
            remove_files(asc, src)

        # detached signatures: .sig for the binary and .asc for the armored output, and
        # the signed source is looked up by stripping that extension back off
        src, sig, ascsig = reg_workfiles('file', '.txt', '.txt.sig', '.txt.asc')
        for sig, sigext in [(sig, '.sig'), (ascsig, '.asc')]:
            with open(src, 'w+') as f:
                f.write('Hello world')
            params = ['--homedir', RNPDIR, '--keyfile', seckey, '--password', PASSWORD,
                      '--sign', src, '--detached']
            if sigext == '.asc':
                params += ['--armor']
            ret, _, err = run_proc(RNP, params)
            self.assertEqual(ret, 0, 'rnp detached signing failed for ' + sigext)
            self.assertTrue(os.path.isfile(sig), 'no detached signature for ' + sigext)
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey,
                                         '--verify', sig])
            self.assertEqual(ret, 0, 'rnp detached verification failed for ' + sigext)
            self.assertRegex(err, r'(?s)^.*Good signature made.*$')
            remove_files(sig)

        # a detached signature with an unrecognized extension cannot be matched to its
        # source, unless --source is given
        sig = os.path.join(WORKDIR, 'file.txt.some')
        with open(src, 'w+') as f:
            f.write('Hello world')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey,
                                     '--password', PASSWORD, '--sign', src, '--detached',
                                     '--output', sig])
        self.assertEqual(ret, 0, 'rnp detached signing failed')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--verify', sig])
        self.assertEqual(ret, 1, 'detached signature with a wrong extension was accepted')
        self.assertRegex(err, r'(?s)^.*Unsupported detached signature extension\..*$')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--keyfile', seckey, '--verify', sig,
                                     '--source', src])
        self.assertEqual(ret, 0, 'rnp detached verification with --source failed')
        self.assertRegex(err, r'(?s)^.*Good signature made.*$')
        remove_files(sig, src)

    def test_operation_receipts(self):
        # Earlier Misc tests may have cleared the keyrings: restore the
        # signing and encryption keys this test relies on.
        clear_keyrings()
        rnp_genkey_rsa(KEY_ENCRYPT)
        rnp_genkey_rsa(KEY_SIGN_GPG)
        gpg_import_pubring()
        gpg_import_secring()

        def sha256_bytes(data):
            return hashlib.sha256(data).hexdigest()

        def sha256_file(path):
            return sha256_bytes(read_file_bytes(path))

        def check_receipt(path, op, mode=None, status='success'):
            with open(path) as f:
                receipt = json.load(f)
            self.assertEqual(receipt['schema'], 'rnp-operation-receipt')
            self.assertEqual(receipt['schema_version'], 1)
            self.assertRegex(receipt['rnp_version'], r'^\d+\.\d+\.\d+')
            self.assertEqual(receipt['operation'], op)
            if mode is not None:
                self.assertEqual(receipt['mode'], mode)
            self.assertEqual(receipt['status'], status)
            self.assertIsInstance(receipt['algorithm'], str)
            self.assertTrue(receipt['algorithm'])
            self.assertIsInstance(receipt['hash'], str)
            self.assertTrue(receipt['hash'])
            self.assertIsInstance(receipt['key_fingerprints'], list)
            self.assertIsInstance(receipt['policy_profile'], str)
            self.assertIn('started', receipt['timestamps'])
            self.assertIn('finished', receipt['timestamps'])
            self.assertGreaterEqual(receipt['timestamps']['finished'],
                                    receipt['timestamps']['started'])
            for field in ('input_sha256', 'output_sha256'):
                self.assertRegex(receipt[field], r'^[0-9a-f]{64}$')
            self.assertIn('input_size', receipt)
            self.assertIn('output_size', receipt)
            if status == 'failure':
                self.assertTrue(receipt.get('failure_reason'))
            else:
                self.assertNotIn('failure_reason', receipt)
            self.assertTrue(os.path.isfile(path + '.sig'))
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--verify', path + '.sig'])
            self.assertEqual(ret, 0, 'receipt signature verification failed: ' + err)
            return receipt

        signer = escape_regex(KEY_SIGN_GPG)
        recipient = escape_regex(KEY_ENCRYPT)

        # detached signature
        src, dsig, drcpt = reg_workfiles('receipt', '.txt', '.txt.sig', '.detached.json')
        random_text(src, 100)
        params = ['--homedir', RNPDIR, '--password', PASSWORD, '--sign', '--detach',
                  '--userid', signer, src, '--output', dsig, '--receipt', drcpt]
        ret, _, err = run_proc(RNP, params)
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(drcpt, 'sign', mode='detached')
        self.assertEqual(receipt['algorithm'], 'RSA')
        self.assertEqual(receipt['hash'], 'SHA256')
        self.assertTrue(receipt['key_fingerprints'])
        self.assertEqual(receipt['policy_profile'], 'default')
        self.assertEqual(receipt['input_sha256'], sha256_file(src))
        self.assertEqual(receipt['input_size'], os.path.getsize(src))
        self.assertEqual(receipt['output_sha256'], sha256_file(dsig))
        self.assertEqual(receipt['output_size'], os.path.getsize(dsig))
        # offline verification with the signature and source as two arguments
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--verify', drcpt + '.sig', drcpt])
        self.assertEqual(ret, 0, err)

        # cleartext signature
        csig, crcpt = reg_workfiles('receipt', '.txt.asc', '.clear.json')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD,
                                     '--clearsign', '--userid', signer, src,
                                     '--output', csig, '--receipt', crcpt])
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(crcpt, 'sign', mode='cleartext')
        self.assertEqual(receipt['input_sha256'], sha256_file(src))
        self.assertEqual(receipt['output_sha256'], sha256_file(csig))

        # attached (encrypted) signature
        asig, arcpt = reg_workfiles('receipt', '.txt.pgp', '.attached.json')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD,
                                     '--sign', '--userid', signer, src,
                                     '--output', asig, '--receipt', arcpt])
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(arcpt, 'sign', mode='attached')
        self.assertEqual(receipt['input_sha256'], sha256_file(src))
        self.assertEqual(receipt['output_sha256'], sha256_file(asig))

        # encrypt-and-sign
        esig, ercpt = reg_workfiles('receipt', '.enc.pgp', '.encrypt.json')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--allow-legacy-encryption',
                  '--encrypt', '-r', recipient, '--sign', '--userid', signer, src,
                  '--output', esig, '--receipt', ercpt])
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(ercpt, 'encrypt', mode='binary')
        self.assertEqual(receipt['algorithm'], 'AES256')
        self.assertEqual(receipt['hash'], 'SHA256')
        self.assertEqual(len(receipt['key_fingerprints']), 2)
        self.assertEqual(receipt['input_sha256'], sha256_file(src))
        self.assertEqual(receipt['output_sha256'], sha256_file(esig))

        # decrypt
        dec, decrcpt = reg_workfiles('receipt', '.dec', '.decrypt.json')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--decrypt', esig,
                  '--output', dec, '--receipt', decrcpt, '--receipt-key', signer])
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(decrcpt, 'decrypt', mode='inline')
        self.assertEqual(receipt['algorithm'], 'AES256')
        self.assertEqual(receipt['input_sha256'], sha256_file(esig))
        self.assertEqual(receipt['output_sha256'], sha256_file(src))
        compare_files(src, dec, RNP_DATA_DIFFERS)

        # detached verification (success and failure)
        vrcpt, vdrcpt = reg_workfiles('receipt', '.verify.json', '.verify-fail.json')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--verify', dsig,
                  '--receipt', vrcpt, '--receipt-key', signer])
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(vrcpt, 'verify', mode='detached')
        self.assertEqual(receipt['input_sha256'], sha256_file(dsig))
        self.assertEqual(receipt['source_sha256'], sha256_file(src))
        self.assertEqual(receipt['source_size'], os.path.getsize(src))

        bad = reg_workfiles('receipt-bad', '.bin')[0]
        with open(bad, 'wb') as f:
            f.write(read_file_bytes(src) + b'tampered')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--verify', dsig,
                  '--source', bad, '--receipt', vdrcpt, '--receipt-key', signer])
        self.assertNotEqual(ret, 0)
        receipt = check_receipt(vdrcpt, 'verify', mode='detached', status='failure')
        self.assertIn('signature', receipt['failure_reason'].lower())
        self.assertEqual(receipt['source_sha256'], sha256_file(bad))

        # inline verification of the attached signature
        ircpt = reg_workfiles('receipt-inline', '.json')[0]
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--verify', asig,
                  '--receipt', ircpt, '--receipt-key', signer])
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(ircpt, 'verify', mode='inline')
        self.assertEqual(receipt['input_sha256'], sha256_file(asig))
        self.assertEqual(receipt['output_sha256'], sha256_file(src))

        # security profile recorded in the receipt
        prcpt, psig = reg_workfiles('receipt-profile', '.json', '.sig')
        ret, _, err = run_proc(
            RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--security-profile',
                  'classical', '--sign', '--detach', '--userid', signer, src,
                  '--output', psig, '--receipt', prcpt])
        self.assertEqual(ret, 0, err)
        receipt = check_receipt(prcpt, 'sign', mode='detached')
        self.assertEqual(receipt['policy_profile'], 'classical')

        # tampering with the recorded input or output hash breaks the signature
        original = read_file_bytes(drcpt)
        for field in (b'input_sha256', b'output_sha256'):
            with open(drcpt, 'rb') as f:
                data = f.read()
            marker = b'"' + field + b'":"'
            pos = data.find(marker)
            self.assertNotEqual(pos, -1)
            pos += len(marker)
            flipped = b'0' if data[pos:pos + 1] != b'0' else b'1'
            tampered = data[:pos] + flipped + data[pos + 1:]
            self.assertNotEqual(original, tampered)
            with open(drcpt, 'wb') as f:
                f.write(tampered)
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--verify', drcpt + '.sig'])
            self.assertNotEqual(ret, 0, 'tampered receipt accepted for ' + field.decode())
            with open(drcpt, 'wb') as f:
                f.write(original)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--verify', drcpt + '.sig'])
        self.assertEqual(ret, 0, err)

    def test_interactive_password(self):
        # Reuse password for subkey, say "yes"
        stdinstr = 'password\npassword\ny\n'
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--generate-key'], stdinstr)
        self.assertEqual(ret, 0)
        # Do not reuse same password for subkey, say "no"
        stdinstr = 'password\npassword\nN\nsubkeypassword\nsubkeypassword\n'
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--generate-key'], stdinstr)
        self.assertEqual(ret, 0)
        # Set empty password and reuse it
        stdinstr = '\n\ny\ny\n'
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--generate-key'], stdinstr)
        self.assertEqual(ret, 0)

    def test_set_current_time(self):
        # Too old date
        gparam = ['--homedir', RNPDIR2, '--notty', '--password', PASSWORD, '--generate-key', '--numbits', '2048', '--current-time']
        rparam = ['--homedir', RNPDIR2, '--notty', '--remove-key']
        ret, out, err = run_proc(RNPK, gparam + ['1950-01-02', '--userid', 'key-1950'])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*invalid date: 1950-01-02.*$')
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-1950'], 'y\n')
        self.assertEqual(ret, 0)

        # Old unix timestamp
        ret, out, _ = run_proc(RNPK, gparam + ['1000', '--userid', 'key-ts-1000'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*sec.*1970\-01\-0.*EXPIRES 1972\-.*ssb.*1970\-01\-0.*EXPIRES 1972\-.*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-ts-1000'], 'y\n')
        self.assertEqual(ret, 0)

        # Modern timestamp
        ret, out, _ = run_proc(RNPK, gparam + ['1727777777', '--userid', 'key-ts-modern'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*sec.*2024\-10\-.*EXPIRES 2026\-.*ssb.*2024\-10\-0.*EXPIRES 2026\-.*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-ts-modern'], 'y\n')
        self.assertEqual(ret, 0)

        # Try day 31 of the 30-day month
        ret, out, err = run_proc(RNPK, gparam + ['2024-06-31', '--userid', 'key-31'])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*invalid date: 2024-06-31.*$')
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-31'], 'y\n')
        self.assertEqual(ret, 0)

        # Try day 32 of the 31-day month
        ret, out, err = run_proc(RNPK, gparam + ['2024-05-32', '--userid', 'key-32'])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*invalid date: 2024-05-32.*$')
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-32'], 'y\n')
        self.assertEqual(ret, 0)

        # Try 29 of February for non-leap year
        ret, out, err = run_proc(RNPK, gparam + ['2022-02-29', '--userid', 'key-2922'])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*invalid date: 2022-02-29.*$')
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-2922'], 'y\n')
        self.assertEqual(ret, 0)

        # Try 29 of February for leap year
        ret, out, err = run_proc(RNPK, gparam + ['2024-02-29', '--userid', 'key-2924'])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*invalid date.*$')
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*sec.*2024\-02\-.*EXPIRES 2026\-.*ssb.*2024\-02\-.*EXPIRES 2026\-.*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-2924'], 'y\n')
        self.assertEqual(ret, 0)

        # Try wrong month number
        ret, out, err = run_proc(RNPK, gparam + ['2022-17-29', '--userid', 'key-17m'])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*invalid date: 2022-17-29.*$')
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*$')
        ret, _, _ = run_proc(RNPK, rparam + ['key-17m'], 'y\n')
        self.assertEqual(ret, 0)

        # Try too large expiration month value
        ret, _, err = run_proc(RNPK, gparam + ['2024-02-29', '--expiration', '9999999999999m', '--userid', 'key-2924'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Invalid expiration \'9999999999999\'.*$')
        self.assertRegex(err, r'(?s)^.*Failed to set primary key expiration..*$')

        # Try too large expiration in years
        ret, _, err = run_proc(RNPK, gparam + ['2024-02-29', '--expiration', '1000y', '--userid', 'key-2924'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Expiration value exceed 32 bit.*$')
        self.assertRegex(err, r'(?s)^.*Failed to set primary key expiration..*$')

        # Try too distant date for expiration
        ret, out, err = run_proc(RNPK, gparam + ['2024-02-29', '--expiration', '3024-02-29', '--userid', 'key-2924'])
        if time_t_is_greater_than_32bit():
            self.assertEqual(ret, 1)
            self.assertRegex(err, r'(?s)^.*Expiration time exceeds 32-bit value.*$')
            self.assertRegex(err, r'(?s)^.*Failed to set primary key expiration..*$')
        else:
            self.assertEqual(ret, 0)
            self.assertRegex(err, r'(?s)^.*Warning: date 3024-02-29 is beyond of 32-bit time_t, so timestamp was reduced to maximum supported value.*$')
            self.assertRegex(out, r'(?s)^.*EXPIRES >=2038-01-19.*$')
            ret, _, _ = run_proc(RNPK, rparam + ['key-2924'], 'y\n')
            self.assertEqual(ret, 0)

        # Generate key back in the past
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--notty', '--password', PASSWORD, '--generate-key', '--current-time', '2015-02-02', '--userid', 'key-2015'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Generating a new key\.\.\..*sec.*2015\-02\-0.*EXPIRES 2017\-.*ssb.*2015\-02\-0.*EXPIRES 2017\-.*$')
        # List keys
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--notty', '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*pub.*created 2015-02-0.*expired 2017.*sub.*created 2015-02-0.*expired 2017.*$')
        self.assertNotRegex(out, r'(?s)^.*\[INVALID\].*$')
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--notty', '--current-time', '2015-02-04', '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*pub.*created 2015-02-0.*expires 2017.*sub.*created 2015-02-0.*expires 2017.*$')
        # Create workfile
        src, sig, enc = reg_workfiles('cleartext', '.txt', '.txt.sig', '.txt.enc')
        with open(src, 'w+') as f:
            f.write('Hello world')
        # Sign with key from the past
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-u', 'key-2015', '-s', src, '--output', sig])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Failed to add signature.*$')
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-u', 'key-2015', '--current-time', '2015-02-03', '-s', src, '--output', sig])
        self.assertEqual(ret, 0)
        # List packets
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--list-packets', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*signature creation time.*2015\).*signature expiration time.*$')
        # Verify with the expired key
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR2, '-v', sig, '--output', '-'])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*2015.*pub.*\[SC\] \[EXPIRED 2017.*$')
        self.assertRegex(out, r'(?s)^.*Hello world.*$')
        # Encrypt with the expired key
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '-r', 'key-2015', '-e', src, '--output', enc])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Failed to add recipient.*$')
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR2, '-r', 'key-2015', '--current-time', '2015-02-03', '-e', src, '--output', enc])
        self.assertEqual(ret, 0)
        # Decrypt with the expired key
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-d', enc, '--output', '-'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Hello world.*$')

    def test_sign_add_signature_failure_reason(self):
        """Issue #1841: when a signature cannot be added, the CLI must report the reason
        and identify the key, instead of the bare 'Failed to add signature'."""
        gparam = ['--homedir', RNPDIR2, '--notty', '--password', PASSWORD, '--generate-key',
                  '--numbits', '2048']
        # key-early is created first, key-late is created a month later
        ret, _, _ = run_proc(RNPK, gparam + ['--current-time', '2024-01-01', '--userid', 'key-early'])
        self.assertEqual(ret, 0, 'failed to generate the early key')
        ret, _, _ = run_proc(RNPK, gparam + ['--current-time', '2024-02-01', '--userid', 'key-late'])
        self.assertEqual(ret, 0, 'failed to generate the late key')
        # Pick up the fingerprint of the late key
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--notty', '--list-keys', '--userid',
                                      'key-late'])
        self.assertEqual(ret, 0, 'failed to list keys')
        match = re.search(r'fingerprint\s+([0-9a-f ]{39,})\s*\n\s+uid\s+key-late', out)
        self.assertTrue(match, 'failed to find the late key fingerprint')
        late_fpr = match.group(1).replace(' ', '')

        src, sig, enc = reg_workfiles('addsig', '.txt', '.txt.sig', '.txt.pgp')
        with open(src, 'w+') as f:
            f.write('Hello world')
        # At 2024-01-15 the key-late does not exist yet, so it cannot be used for signing
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-u', 'key-late',
                                     '--current-time', '2024-01-15', '-s', src, '--output', sig])
        self.assertEqual(ret, 1, 'signing with the non-existing key must fail')
        self.assertRegex(err, r'(?s)^.*Failed to add signature for key ' + late_fpr +
                         r': No suitable key.*$')
        # The same applies to the encrypt-and-sign operation
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-r', 'key-early',
                                     '-u', 'key-late', '--current-time', '2024-01-15', '--sign',
                                     '--encrypt', src, '--output', enc])
        self.assertEqual(ret, 1, 'encrypting-and-signing with the non-existing key must fail')
        self.assertRegex(err, r'(?s)^.*Failed to add signature for key ' + late_fpr +
                         r': No suitable key.*$')

    def test_sign_expiration_date(self):
        """Issue #1421: `rnp --sign --expiration yyyy-mm-dd` must turn the date into a
        signature expiration time relative to the signature creation time, and not add up
        the date's timestamp to it."""
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--notty', '--password', PASSWORD,
                                    '--generate-key', '--numbits', '2048', '--current-time',
                                    '2024-01-01', '--userid', 'exp-sign'])
        self.assertEqual(ret, 0, 'failed to generate the signing key')
        src, sig, ver = reg_workfiles('sigexp', '.txt', '.txt.sig', '.txt.ver')
        with open(src, 'w+') as f:
            f.write('Hello world')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-u', 'exp-sign',
                                     '--current-time', '2024-01-01', '--expiration', '2024-01-31',
                                     '-s', src, '--output', sig])
        self.assertEqual(ret, 0, 'signing with the expiration date failed: ' + err)
        # Check the signature's creation and expiration times
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--list-packets', sig])
        self.assertEqual(ret, 0, 'failed to list signature packets')
        match = re.search(r'signature creation time: (\d+).*signature expiration time: (\d+)',
                          out,
                          re.S)
        self.assertTrue(match, 'failed to find signature creation/expiration time')
        create = int(match.group(1))
        expire = int(match.group(2))
        # Both dates are in the local time zone, as parsed by the CLI
        expected_create = int(time.mktime((2024, 1, 1, 0, 0, 0, 0, 0, -1)))
        expected_expire = int(time.mktime((2024, 1, 31, 0, 0, 0, 0, 0, -1))) - expected_create
        self.assertEqual(create, expected_create, 'wrong signature creation time')
        self.assertEqual(expire, expected_expire, 'wrong signature expiration time')
        # The signature is valid before the expiration and expired after it
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--current-time', '2024-01-15', '-v', sig])
        self.assertEqual(ret, 0, 'signature must be valid before the expiration: ' + err)
        self.assertRegex(err, r'(?s)^.*Good signature made.*Valid until .*Jan 31.*2024.*$')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--current-time', '2024-02-15', '-v', sig])
        self.assertEqual(ret, 1, 'signature must be expired after the expiration')
        self.assertRegex(err, r'(?s)^.*EXPIRED signature made.*Valid until .*Jan 31.*2024.*$')
        remove_files(src, sig, ver)

    def test_homedir_not_writable(self):
        """Issue #2213: read-only operations must work with the non-writable home
        directory, while the keystore-writing ones must fail cleanly."""
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            self.skipTest('directory permissions are not enforced for root')
        if is_windows():
            self.skipTest('directory permissions are not enforced on Windows')
        rodir = os.path.join(RNPDIR2, 'read-only')
        os.mkdir(rodir, 0o700)
        ret, _, err = run_proc(RNPK, ['--homedir', rodir, '--notty', '--password', PASSWORD,
                                      '--generate-key', '--numbits', '2048', '--userid', 'ro-key'])
        self.assertEqual(ret, 0, 'failed to generate key in the temporary homedir: ' + err)
        src, sig = reg_workfiles('rohome', '.txt', '.txt.sig')
        with open(src, 'w+') as f:
            f.write('Hello world')
        ret, _, err = run_proc(RNP, ['--homedir', rodir, '--password', PASSWORD, '-u', 'ro-key',
                                     '-s', src, '--output', sig])
        self.assertEqual(ret, 0, 'failed to sign with the writable homedir: ' + err)
        try:
            os.chmod(rodir, 0o500)
            NOT_WRITABLE = r'(?s)^.*Warning: home directory .* is not writable.*$'
            # Read-only operations must succeed
            ret, out, err = run_proc(RNPK, ['--homedir', rodir, '--notty', '--list-keys'])
            self.assertEqual(ret, 0, 'key listing must work with the non-writable homedir')
            self.assertRegex(out, r'(?s)^.*uid\s+ro-key.*$')
            self.assertRegex(err, NOT_WRITABLE)
            self.assertNotRegex(err, RE_KEYSTORE_INFO)
            ret, out, err = run_proc(RNP, ['--homedir', rodir, '-v', sig])
            self.assertEqual(ret, 0, 'verification must work with the non-writable homedir')
            self.assertRegex(err, r'(?s)^.*Good signature made.*$')
            self.assertRegex(err, NOT_WRITABLE)
            # Keystore modification must fail cleanly
            os.chmod(os.path.join(rodir, PUBRING), 0o400)
            os.chmod(os.path.join(rodir, SECRING), 0o400)
            ret, _, err = run_proc(RNPK, ['--homedir', rodir, '--notty', '--import',
                                          data_path(KEY_ALICE_PUB)])
            self.assertEqual(ret, 1, 'key import must fail with the non-writable homedir')
            self.assertRegex(err, NOT_WRITABLE)
            self.assertRegex(err, r'(?s)^.*failed to write pubring to path .*' + PUBRING +
                             r'.*: Error writing file.*$')
            self.assertNotRegex(err, RE_KEYSTORE_INFO)
        finally:
            # Restore permissions, so the cleanup can remove the directory
            for fname in os.listdir(rodir):
                os.chmod(os.path.join(rodir, fname), 0o600)
            os.chmod(rodir, 0o700)
        remove_files(src, sig)

    def test_wrong_passfd(self):
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', '999', '--userid',
                                      'test_wrong_passfd', '--generate-key', '--expert'], '22\n')
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Cannot open fd 999 for reading')
        self.assertRegex(err, r'(?s)^.*fatal: failed to initialize rnpkeys')

    def test_keystore_formats(self):
        # Use wrong keystore format
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--keystore-format', 'WRONG', '--list-keys'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Unsupported keystore format: "WRONG"')
        # Use G10 keystore format
        RNPG10 = RNPDIR + '/g10'
        # os.mkdir(RNPG10, 0o700)
        kring = shutil.copytree(data_path(KEYRING_DIR_3), RNPG10)
        if RNP_G10:
            ret, _, err = run_proc(RNPK, ['--homedir', kring, '--keystore-format', 'G10', '--list-keys'])
            self.assertEqual(ret, 1)
            self.assertRegex(err, r'(?s)^.*Warning: no keys were loaded from the keyring \'.*private-keys-v1.d\'')
            # Use G21 keystore format, which reads the secret keys in the G10 format
            ret, out, _ = run_proc(RNPK, ['--homedir', kring, '--keystore-format', 'GPG21', '--list-keys'])
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*2 keys found')
        shutil.rmtree(RNPG10, ignore_errors=True)

    def test_no_twofish(self):
        if (RNP_TWOFISH):
            self.skipTest('Twofish is available')
        src, dst, dec = reg_workfiles('cleartext', '.txt', '.pgp', '.dec')
        random_text(src, 100)
        # Attempt to encrypt to twofish
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--cipher', 'twofish', '--output', dst, '-e', src])
        self.assertEqual(ret, 2)
        self.assertFalse(os.path.isfile(dst))
        self.assertRegex(err, r'(?s)^.*Unsupported encryption algorithm: twofish')
        # Symmetrically encrypt with GnuPG
        gpg_symencrypt_file(src, dst, 'TWOFISH')
        # Attempt to decrypt
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', dec, '-d', dst])
        self.assertEqual(ret, 1)
        self.assertFalse(os.path.isfile(dec))
        self.assertRegex(err, r'(?s)^.*failed to start cipher')
        # Public-key encrypt with GnuPG
        kpath = path_for_gpg(data_path(PUBRING_1))
        os.remove(dst)
        ret, _, _ = run_proc(GPG, ['--homedir', GPGHOME, '--no-default-keyring', '--batch', '--keyring', kpath, '-r', 'key0-uid0',
                                   '--trust-model', 'always', '--cipher-algo', 'TWOFISH', '--output', dst, '-e', src])
        self.assertEqual(ret, 0)
        # Attempt to decrypt
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--output', dec, '-d', dst])
        self.assertEqual(ret, 1)
        self.assertFalse(os.path.isfile(dec))
        self.assertRegex(err, r'(?s)^.*Unsupported symmetric algorithm 10')

    def test_no_idea(self):
        if (RNP_IDEA):
            self.skipTest('IDEA is available')
        src, dst, dec = reg_workfiles('cleartext', '.txt', '.pgp', '.dec')
        random_text(src, 100)
        # Attempt to encrypt to twofish
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--cipher', 'idea', '--output', dst, '-e', src])
        self.assertEqual(ret, 2)
        self.assertFalse(os.path.isfile(dst))
        self.assertRegex(err, r'(?s)^.*Unsupported encryption algorithm: idea')
        # Symmetrically encrypt with GnuPG
        gpg_symencrypt_file(src, dst, 'IDEA')
        # Attempt to decrypt
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', dec, '-d', dst])
        self.assertEqual(ret, 1)
        self.assertFalse(os.path.isfile(dec))
        self.assertRegex(err, r'(?s)^.*failed to start cipher')
        # Public-key encrypt with GnuPG
        kpath = path_for_gpg(data_path(PUBRING_1))
        os.remove(dst)
        params = ['--no-default-keyring', '--batch', '--keyring', kpath, '-r', 'key0-uid0', '--trust-model', 'always', '--cipher-algo', 'IDEA', '--output', dst, '-e', src]
        if GPG_NO_OLD:
            params.insert(1, '--allow-old-cipher-algos')
        ret, _, _ = run_proc(GPG, params)
        self.assertEqual(ret, 0)
        # Attempt to decrypt
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--output', dec, '-d', dst])
        self.assertEqual(ret, 1)
        self.assertFalse(os.path.isfile(dec))
        self.assertRegex(err, r'(?s)^.*Unsupported symmetric algorithm 1')
        # List secret key, encrypted with IDEA
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', data_path('keyrings/4/rsav3-s.asc')])
        self.assertEqual(ret, 0)
        self.assertNotRegex(out, r'(?s)^.*failed to process packet')
        self.assertRegex(out, r'(?s)^.*secret key material.*symmetric algorithm: 1 .IDEA.')
        # Import secret key - must succeed.
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('keyrings/4/rsav3-s.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*sec.*7d0bc10e933404c9.*INVALID')

    def test_subkey_binding_on_uid(self):
        # Import key with deleted subkey packet (so subkey binding is attached to the uid)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_key_edge_cases/alice-uid-binding.pgp')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*pub.*0451409669ffde3c.*alice@rnp.*$')
        # List keys - make sure rnp doesn't attempt to validate wrong sig
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR2, '--list-keys', '--with-sigs'])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*wrong lbits.*$')
        self.assertRegex(err, r'(?s)^.*Invalid binding signature key type.*$')
        self.assertRegex(out, r'(?s)^.*sig.*alice@rnp.*.*sig.*alice@rnp.*invalid.*$')

    def test_key_locate(self):
        seckey = data_path(SECRING_1)
        pubkey = data_path(PUBRING_1)
        src, sig = reg_workfiles('cleartext', '.txt', '.sig')
        random_text(src, 1200)
        # Try non-existing key
        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '-u', 'alice', '--sign', src, '--output', sig])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'(?s)^.*Cannot find key matching "alice".*')
        # Match via partial uid
        ret, _, _ = run_proc(RNP, ['--keyfile', seckey, '-u', 'key0', '--password', PASSWORD, '--sign', src, '--output', sig])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*7bc6709b15c23a4a.*Signature\(s\) verified successfully.*')
        remove_files(sig)
        R_GOOD_SIG = r'(?s)^.*Good signature made.*2fcadf05ffa501bb.*Signature\(s\) verified successfully.*'
        # Match via keyid with hex prefix
        ret, _, _ = run_proc(RNP, ['--keyfile', seckey, '-u', '0x2fcadf05ffa501bb', '--password', PASSWORD, '--sign', src, '--output', sig])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD_SIG)
        remove_files(sig)
        # Match via keyid with spaces/tabs
        ret, _, _ = run_proc(RNP, ['--keyfile', seckey, '-u', '0X 2FCA DF05\tFFA5\t01BB', '--password', PASSWORD, '--sign', src, '--output', sig])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD_SIG)
        remove_files(sig)
        # Match via half of the keyid
        ret, _, _ = run_proc(RNP, ['--keyfile', seckey, '-u', 'FFA501BB', '--password', PASSWORD, '--sign', src, '--output', sig])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD_SIG)
        remove_files(sig)
        # Match via fingerprint
        ret, _, _ = run_proc(RNP, ['--keyfile', seckey, '-u', 'be1c4ab9 51F4C2F6 b604c7f8 2FCADF05 ffa501bb', '--password', PASSWORD, '--sign', src, '--output', sig])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD_SIG)
        remove_files(sig)
        # Match via grip
        ret, _, _ = run_proc(RNP, ['--keyfile', seckey, '-u', '0xb2a7f6c34aa2c15484783e9380671869a977a187', '--password', PASSWORD, '--sign', src, '--output', sig])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD_SIG)
        remove_files(sig)
        # Match via regexp
        ret, _, _ = run_proc(RNP, ['--keyfile', seckey, '-u', 'key[12].uid.', '--password', PASSWORD, '--sign', src, '--output', sig])
        self.assertEqual(ret, 0)
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-v', sig])
        self.assertEqual(ret, 0)
        self.assertRegex(err, R_GOOD_SIG)

    def test_conflicting_commands(self):
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--generate-key', '--import', '--revoke-key', '--list-keys'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Conflicting commands!*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '-g', '-l'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Conflicting commands!*')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--sign', '--verify', '--decrypt', '--list-packets'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Conflicting commands!*')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '-s', '-v'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Conflicting commands!*')

    def test_hidden_recipient_v6_two_anonymous(self):
        # Delta Chat (rpgp) style: v6 PKESKs with anonymous recipient + SEIPDv2.
        # Our key may be the first or the second of several anonymous recipients.
        seckey = data_path('test_messages/dc-anon-v6/sec.asc')
        for name in ['msg-one-anon.pgp', 'msg-two-anon-first.pgp', 'msg-two-anon-second.pgp']:
            msg = data_path('test_messages/dc-anon-v6/' + name)
            ret, out, _ = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-d', msg, '--output', '-'])
            if not RNP_CRYPTO_REFRESH:
                continue
            self.assertEqual(ret, 0, name)
            self.assertIn('hello from deltachat core', out)

    def test_hidden_recipient(self):
        seckey = data_path(SECRING_1)
        msg1 = data_path('test_messages/message.txt.enc-hidden-1')
        msg2 = data_path('test_messages/message.txt.enc-hidden-2')
        pswd = 'password\n'
        pswds = 'password\npassword\npassword\npassword\n'
        R_MSG = r'(?s)^.*This is test message to be signed.*'
        H_MSG1 = r'(?s)^.*Warning: message has hidden recipient, but it was ignored. Use --allow-hidden to override this.*'
        H_MSG2 = r'(?s)^.*This message has hidden recipient. Will attempt to use all secret keys for decryption.*'
        # Try to decrypt message without valid key
        ret, out, err = run_proc(RNP, ['--keyfile', data_path(KEY_ALICE_SUB_SEC), '--notty', '-d', msg1], pswd)
        self.assertEqual(ret, 1)
        self.assertNotRegex(out, R_MSG)
        self.assertNotRegex(out, r'(?s)^.*Enter password for key.*')
        self.assertRegex(err, H_MSG1)
        # Try to decrypt message with first recipient hidden, it must not be asked for
        ret, out, _ = run_proc(RNP, ['--keyfile', seckey, '--notty', '-d', msg1], pswd)
        self.assertEqual(ret, 0)
        self.assertRegex(out, R_MSG)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x326EF111425D14A5 to decrypt.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*')
        # Try to decrypt message with first recipient hidden, providing wrong password
        ret, out, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '-d', msg1], '123\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x326EF111425D14A5 to decrypt.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*')
        self.assertRegex(err, H_MSG1)
        # Try to decrypt message with second recipient hidden
        ret, out, _ = run_proc(RNP, ['--keyfile', seckey, '--notty', '-d', msg2], pswd)
        self.assertEqual(ret, 0)
        self.assertRegex(out, R_MSG)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x8A05B89FAD5ADED1 to decrypt.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*')
        # Try to decrypt message with second recipient hidden, wrong password
        ret, out, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '-d', msg2], '123\n')
        self.assertEqual(ret, 1)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x8A05B89FAD5ADED1 to decrypt.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*')
        self.assertRegex(err, H_MSG1)
        # Allow hidden recipient, specifying valid password
        ret, out, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-d', msg1], pswds)
        self.assertEqual(ret, 0)
        self.assertRegex(err, H_MSG2)
        self.assertRegex(out, R_MSG)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x1ED63EE56FADC34D.*0x8A05B89FAD5ADED1.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*Enter password.*')
        # Allow hidden recipient, specifying all wrong passwords
        ret, out, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-d', msg1], '1\n1\n1\n1\n')
        self.assertEqual(ret, 1)
        self.assertRegex(err, H_MSG2)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x1ED63EE56FADC34D.*0x8A05B89FAD5ADED1.*0x326EF111425D14A5.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*Enter password.*Enter password.*')
        # Allow hidden recipient, specifying invalid password for first recipient and valid password for hidden, message 2
        ret, out, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-d', msg2], '1\npassword\npassword\n')
        self.assertEqual(ret, 0)
        self.assertRegex(err, H_MSG2)
        self.assertRegex(out, R_MSG)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x8A05B89FAD5ADED1.*0x54505A936A4A970E.*0x326EF111425D14A5.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*Enter password.*Enter password.*')
        # Allow hidden recipient, specifying invalid password for all, message 2
        ret, out, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-d', msg2], '1\n1\n1\n1\n')
        self.assertEqual(ret, 1)
        self.assertRegex(err, H_MSG2)
        self.assertRegex(out, r'(?s)^.*Enter password for key 0x8A05B89FAD5ADED1.*0x54505A936A4A970E.*0x326EF111425D14A5.*')
        self.assertNotRegex(out, r'(?s)^.*Enter password.*Enter password.*Enter password.*Enter password.*')

    def test_hash_algorithms(self):
        # Sign and encrypt with every supported hash algorithm via --hash, checking that the
        # requested one is the one actually used. SHA3-256 and SHA3-512 must work for the
        # classical keys as well, not only for the post-quantum ones, see #853.
        src, sig, enc, dec = reg_workfiles('cleartext', '.txt', '.sig', EXT_PGP, '.dec')
        random_text(src, 120)
        # hash algorithm name as rnp reports it, and its id from the RFC 9580 registry
        hashes = [('SHA256', 8), ('SHA384', 9), ('SHA512', 10), ('SHA224', 11),
                  ('SHA3-256', 12), ('SHA3-512', 14)]
        if not RNP_SHA3:
            hashes = list(filter(lambda h: not h[0].startswith('SHA3'), hashes))
        self.assertTrue(len(hashes) > 0, 'no hash algorithm to test')

        for halg, hid in hashes:
            hash_alg = r'hash algorithm: ' + str(hid) + r' \(' + re.escape(halg) + r'\)'
            # detached signature: the hash algorithm of the signature itself
            ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD,
                                         '--sign', src, '--output', sig, '--detached', '--hash', halg])
            self.assertEqual(ret, 0, 'rnp sign failed for hash ' + halg)
            ret, out, _ = run_proc(RNP, ['--list-packets', sig])
            self.assertEqual(ret, 0, 'packet listing failed for hash ' + halg)
            self.assertRegex(out, r'(?s)^.*' + hash_alg + r'.*$')
            ret, _, err = run_proc(RNP, ['--keyfile', data_path(PUBRING_1), '--verify', sig,
                                         '--source', src])
            self.assertEqual(ret, 0, 'rnp verify failed for hash ' + halg)
            self.assertRegex(err, r'(?s)^.*Good signature made.*$')
            remove_files(sig)

            # symmetric encryption: the hash algorithm of the s2k specifier
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '-c', src, '--output', enc,
                                         '--password', PASSWORD, '--hash', halg])
            self.assertEqual(ret, 0, 'rnp encryption failed for hash ' + halg)
            ret, out, _ = run_proc(RNP, ['--list-packets', enc])
            self.assertEqual(ret, 0, 'packet listing failed for hash ' + halg)
            self.assertRegex(out, r'(?s)^.*s2k ' + hash_alg + r'.*$')
            rnp_decrypt_file(enc, dec)
            compare_files(src, dec, RNP_DATA_DIFFERS)
            remove_files(enc, dec)

    def test_allow_weak_hash(self):
        # rnpkeys, force weak hashes for key generation
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR2, '-g', '--password=', '--hash', 'MD5'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Hash algorithm \'MD5\' is cryptographically weak!.*Weak hash algorithm detected. Pass --allow-weak-hash option if you really want to use it\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR2, '-g', '--password=', '--hash', 'MD5', '--allow-weak-hash'])
        self.assertEqual(ret, 0)

        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR2, '-g', '--password=', '--hash', 'SHA1'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Hash algorithm \'SHA1\' is cryptographically weak!.*Weak hash algorithm detected. Pass --allow-weak-hash option if you really want to use it\..*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR2, '-g', '--password=', '--hash', 'SHA1', '--allow-weak-hash'])
        self.assertEqual(ret, 0)

        # check non-weak hash
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR2, '-g', '--password=', '--hash', 'SHA3-512'])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*Hash algorithm \'SHA3\-512\' is cryptographically weak!.*')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR2, '-g', '--password=', '--hash', 'SHA3-512', '--allow-weak-hash'])
        self.assertEqual(ret, 0)

        # rnp, force weak hashes for signature
        src, sig = reg_workfiles('cleartext', '.txt', '.sig')
        random_text(src, 120)

        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--sign', src, '--output', sig, '--hash', 'MD5'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Hash algorithm \'MD5\' is cryptographically weak!.*Weak hash algorithm detected. Pass --allow-weak-hash option if you really want to use it\..*')
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--sign', src, '--output', sig, '--hash', 'MD5', '--allow-weak-hash'])
        self.assertEqual(ret, 0)
        remove_files(sig)

        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--sign', src, '--output', sig, '--hash', 'SHA1'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Hash algorithm \'SHA1\' is cryptographically weak!.*Weak hash algorithm detected. Pass --allow-weak-hash option if you really want to use it\..*')
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--sign', src, '--output', sig, '--hash', 'SHA1', '--allow-weak-hash'])
        self.assertEqual(ret, 0)
        remove_files(sig)

        # check non-weak hash
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--sign', src, '--output', sig, '--hash', 'SHA3-512'])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*Hash algorithm \'SHA3\-512\' is cryptographically weak!.*')
        remove_files(sig)
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--sign', src, '--output', sig, '--hash', 'SHA3-512', '--allow-weak-hash'])
        self.assertEqual(ret, 0)
        remove_files(sig)

    def test_allow_sha1_key_sigs(self):
        src, sig = reg_workfiles('cleartext', '.txt', '.sig')
        random_text(src, 120)

        ret, out, _ = run_proc(RNPK, ['--keyfile', data_path(PUBRING_7), '--notty', '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*\[INVALID\].*$')
        ret, out, _ = run_proc(RNPK, ['--keyfile', data_path(PUBRING_7), '--notty', '--list-keys', '--allow-sha1-key-sigs'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*pub.*2024-06-03.*sub.*2024-06-03.*$')
        self.assertNotRegex(out, r'(?s)^.*\[INVALID\].*$')

        ret, _, err = run_proc(RNP, ['--keyfile', data_path(PUBRING_7), '--notty', '--password=', '-e', src, '--output', sig])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Failed to add recipient.*')
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(PUBRING_7), '--notty', '--password=', '-e', src, '--output', sig, '--allow-sha1-key-sigs'])
        self.assertEqual(ret, 0)
        remove_files(sig)

        ret, _, err = run_proc(RNP, ['--keyfile', data_path(PUBRING_7), '--notty', '--password=', '-e', src, '--output', sig, '--hash', 'SHA1'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Hash algorithm \'SHA1\' is cryptographically weak!.*Weak hash algorithm detected. Pass --allow-weak-hash option if you really want to use it\..*')
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(PUBRING_7), '--notty', '--password=', '-e', src, '--output', sig, '--hash', 'SHA1', '--allow-sha1-key-sigs'])
        self.assertEqual(ret, 0)

    def test_allow_old_ciphers(self):
        if not RNP_CAST5:
            self.skipTest("CAST5 not supported")
        ret, _, err = run_proc(RNPK, ['--cipher', 'CAST5', '--homedir', RNPDIR2, '--password', 'password', '--current-time', '2030-01-01',
                                      '--userid', 'test_user', '--generate-key'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Cipher algorithm \'CAST5\' is cryptographically weak!.*Old cipher detected. Pass --allow-old-ciphers option if you really want to use it\..*')
        ret, _, err = run_proc(RNPK, ['--cipher', 'CAST5', '--homedir', RNPDIR2, '--password', 'password', '--current-time', '2030-01-01',
                                      '--userid', 'test_user', '--generate-key', '--allow-old-ciphers'])
        self.assertEqual(ret, 0)

        src, sig = reg_workfiles('cleartext', '.txt', '.sig')
        random_text(src, 120)

        ret, _, err = run_proc(RNP, ['-c', src, '--output', sig, '--cipher', 'CAST5', '--password', 'password', '--current-time', '2030-01-01'])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Cipher algorithm \'CAST5\' is cryptographically weak!.*Old cipher detected. Pass --allow-old-ciphers option if you really want to use it\..*')
        ret, _, err = run_proc(RNP, ['-c', src, '--output', sig, '--cipher', 'CAST5', '--password', 'password', '--current-time', '2030-01-01', '--allow-old-ciphers'])
        self.assertEqual(ret, 0)

    def test_armored_detection_on_cleartext(self):
        ret, out, err = run_proc(RNP, ['--keyfile', data_path(SECRING_1), '--password', PASSWORD, '--clearsign'], 'Hello\n')
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*BEGIN PGP SIGNED MESSAGE.*$')
        self.assertRegex(out, r'(?s)^.*BEGIN PGP SIGNATURE.*$')
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(PUBRING_1), '--verify', '-'], out)
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*$')
        self.assertNotRegex(err, r'(?s)^.*Warning: missing or malformed CRC line.*$')
        self.assertNotRegex(err, r'(?s)^.*wrong armor trailer.*$')

    def test_default_v5_key(self):
        # Import v5 key
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_stream_key_load/v5-rsa-sec.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*sec.*b856a4197113d431.*v5_rsa.*$')
        # Attempt to sign using the default key
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '--armor', '--sign'], 'Hello')
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*Default key not found.*$')
        self.assertRegex(out, r'(?s)^.*BEGIN PGP MESSAGE.*$')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--verify'], out)
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*$')
        # Attempt to sign cleartext using the default key
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '--clearsign'], 'Hello\n')
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*Default key not found.*$')
        self.assertRegex(out, r'(?s)^.*BEGIN PGP SIGNED MESSAGE.*$')
        self.assertRegex(out, r'(?s)^.*BEGIN PGP SIGNATURE.*$')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--verify', '-'], out)
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*$')
        self.assertNotRegex(err, r'(?s)^.*Warning: missing or malformed CRC line.*$')
        self.assertNotRegex(err, r'(?s)^.*wrong armor trailer.*$')
        # Attempt to encrypt using the default key
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR2, '--armor', '--encrypt'], 'Hello')
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'(?s)^.*Default key not found.*$')
        self.assertRegex(out, r'(?s)^.*BEGIN PGP MESSAGE.*$')
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '--decrypt'], out)
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*Hello.*$')

    def test_warning_source_path_prefix_cropping(self):
        ret, _, err = run_proc(RNPK, ['--keyfile', data_path(PUBRING_7), '--notty', '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*\[signature_validate\(\) [/\\]lib[/\\]crypto[/\\]signatures.cpp:[0-9]*\] Insecure hash algorithm [0-9]*, marking signature as invalid.*$')

    def test_armor_with_spaces_import(self):
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_stream_key_load/ecc-25519-pub.spaces.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*pub.*255/EdDSA.*cc786278981b0728.*')
        self.assertRegex(err, r'(?s)^.*Import finished: 1 key processed, 1 new public keys.*')

    def test_gpg_armored(self):
        ret, out, err = run_proc(RNP, ['--homedir', RNP, '--dearmor', data_path('test_messages/message.txt.gpg-armored')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*This is test message to be signed.*')
        self.assertFalse(err)

    def test_armor_headers(self):
        ret, out, err = run_proc(RNP, ['--homedir', RNP, '--dearmor', data_path('test_messages/message.txt.armor-hdrs')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*This is test message to be signed.*')
        self.assertFalse(err)
        ret, out, err = run_proc(RNP, ['--homedir', RNP, '--dearmor', data_path('test_messages/message.txt.armor-wr-trail')])
        self.assertNotEqual(ret, 0)
        self.assertNotRegex(out, r'(?s)^.*This is test message to be signed.*')
        self.assertRegex(err, r'(?s)^.*wrong armor trailer.*')
        self.assertRegex(err, r'(?s)^.*dearmoring failed.*')

    def test_default_rsa_keygen(self):
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR2, '--generate', '--password', PASSWORD])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*sec.*3072/RSA.*\[SC\].*ssb.*3072/RSA.*\[E\].*')
        self.assertNotRegex(err, r'(?s)^.*Keyring directory.*is empty.*')


class Encryption(unittest.TestCase):
    '''
        Things to try later:
        - different public key algorithms
        - different hash algorithms where applicable

        TODO:
        Tests in this test case should be split into many algorithm-specific tests
        (potentially auto generated)
        Reason being - if you have a problem with BLOWFISH size 1000000, you don't want
        to wait until everything else gets
        tested before your failing BLOWFISH
    '''
    # Ciphers list to try during encryption. None will use default
    CIPHERS = [None]
    SIZES = [20, 40, 120, 600, 1000, 5000, 20000, 250000]
    # Compression parameters to try during encryption(s)
    Z = [[None, 0], ['zip'], ['zlib'], ['bzip2'], [None, 1], [None, 9]]
    # Number of test runs - each run picks next encryption algo and size, wrapping on array
    RUNS = 20

    @classmethod
    def setUpClass(cls):
        # Generate keypair in RNP
        rnp_genkey_rsa(KEY_ENCRYPT)
        # Add some other keys to the keyring
        rnp_genkey_rsa('dummy1@rnp')
        rnp_genkey_rsa('dummy2@rnp')
        gpg_import_pubring()
        gpg_import_secring()
        Encryption.CIPHERS += rnp_supported_ciphers(False)
        cipher_skip = []
        if not GPG_3DES:
            cipher_skip += ['3DES']
        if not GPG_IDEA:
            cipher_skip += ['IDEA']
        if not GPG_CAST5:
            cipher_skip += ['CAST5']
        if cipher_skip:
            Encryption.CIPHERS = list(filter(lambda x: x not in cipher_skip, Encryption.CIPHERS))
        if not RNP_BZIP2:
            Encryption.Z = list(filter(lambda z: z[0] != 'bzip2', Encryption.Z))
        Encryption.CIPHERS_R = list_upto(Encryption.CIPHERS, Encryption.RUNS)
        Encryption.SIZES_R = list_upto(Encryption.SIZES, Encryption.RUNS)
        Encryption.Z_R = list_upto(Encryption.Z, Encryption.RUNS)

    @classmethod
    def tearDownClass(cls):
        clear_keyrings()

    def tearDown(self):
        clear_workfiles()

    # Encrypt cleartext file with GPG and decrypt it with RNP,
    # using different ciphers and file sizes
    def test_file_encryption__gpg_to_rnp(self):
        for size, cipher in zip(Encryption.SIZES_R, Encryption.CIPHERS_R):
            gpg_to_rnp_encryption(size, cipher)

    # Encrypt with RNP and decrypt with GPG
    def test_file_encryption__rnp_to_gpg(self):
        for size in Encryption.SIZES:
            file_encryption_rnp_to_gpg(size)

    def test_sym_encryption__gpg_to_rnp(self):
        # Encrypt cleartext with GPG and decrypt with RNP
        for size, cipher, z in zip(Encryption.SIZES_R, Encryption.CIPHERS_R, Encryption.Z_R):
            rnp_sym_encryption_gpg_to_rnp(size, cipher, z)

    def test_sym_encryption__rnp_to_gpg(self):
        # Encrypt cleartext with RNP and decrypt with GPG
        for size, cipher, z in zip(Encryption.SIZES_R, Encryption.CIPHERS_R, Encryption.Z_R):
            rnp_sym_encryption_rnp_to_gpg(size, cipher, z, 1024)

    def test_sym_encryption_s2k_iter(self):
        src, enc = reg_workfiles('cleartext', '.txt', '.gpg')
        # Generate random file of required size
        random_text(src, 20)

        def s2k_iter_run(input_iterations, expected_iterations):
            # Encrypt cleartext file with RNP
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--output', enc, '--password', PASSWORD, '-c', '--s2k-iterations', str(input_iterations), src])
            if ret != 0:
                raise_err('rnp encryption failed', err)
            ret, out, _ = run_proc(RNP, ['--list-packets', enc])
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*s2k iterations: [0-9]+ \(encoded as [0-9]+\).*')
            matches = re.findall(r'(?s)^.*s2k iterations: ([0-9]+) \(encoded as [0-9]+\).*', out)
            if int(matches[0]) != expected_iterations:
                raise_err('unexpected iterations number', matches[0])
            remove_files(enc)

        for iters in [1024, 1088, 0x3e00000]:
            s2k_iter_run(iters, iters)
        clear_workfiles()

    def test_sym_encryption_s2k_msec(self):
        src, enc = reg_workfiles('cleartext', '.txt', '.gpg')
        # Generate random file of required size
        random_text(src, 20)

        def s2k_msec_iters(msec):
            # Encrypt cleartext file with RNP
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--output', enc, '--password', PASSWORD, '-c', '--s2k-msec', str(msec), src])
            if ret != 0:
                raise_err('rnp encryption failed', err)
            ret, out, _ = run_proc(RNP, ['--list-packets', enc])
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*s2k iterations: [0-9]+ \(encoded as [0-9]+\).*')
            matches = re.findall(r'(?s)^.*s2k iterations: (\d+) \(encoded as \d+\).*', out)
            remove_files(enc)
            return int(matches[0])

        iters1msec = s2k_msec_iters(1)
        iters10msec = s2k_msec_iters(10)
        iters100msec = s2k_msec_iters(100)

        disable_test = os.getenv('DISABLE_TEST_S2K_MSEC')
        if disable_test is None:
            self.assertGreaterEqual(iters10msec, iters1msec)
            self.assertGreaterEqual(iters100msec, iters10msec)
        clear_workfiles()

    def test_sym_encryption_wrong_s2k(self):
        src, dst, enc = reg_workfiles('cleartext', '.txt', '.rnp', '.enc')
        random_text(src, 1001)
        # Wrong S2K iterations
        ret, _, err = run_proc(RNP, ['--s2k-iterations', 'WRONG_ITER', '--homedir', RNPDIR, '--password', PASSWORD,
                                     '--output', enc, '-c', src])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Wrong iterations value: WRONG_ITER.*')
        # Wrong S2K msec
        ret, _, err = run_proc(RNP, ['--s2k-msec', 'WRONG_MSEC', '--homedir', RNPDIR, '--password', PASSWORD,
                                     '--output', enc, '-c', src])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Invalid s2k msec value: WRONG_MSEC.*')
        # Overflow
        ret, _, err = run_proc(RNP, ['--s2k-iterations', '999999999999', '--homedir', RNPDIR, '--password', PASSWORD,
                                     '--output', enc, '-c', src])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Wrong iterations value: 999999999999.*')
        self.assertNotRegex(err, r'(?s)^.*std::out_of_range.*')

        ret, _, err = run_proc(RNP, ['--s2k-msec', '999999999999', '--homedir', RNPDIR, '--password', PASSWORD,
                                     '--output', enc, '-c', src])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Invalid s2k msec value: 999999999999.*')
        self.assertNotRegex(err, r'(?s)^.*std::out_of_range.*')

        remove_files(src, dst, enc)

    def test_sym_encryption__rnp_aead(self):
        if not RNP_AEAD:
            self.skipTest('AEAD is not available for RNP - skipping.')
        CIPHERS = rnp_supported_ciphers(True)
        AEADS = [None]
        if RNP_AEAD_EAX:
            AEADS += ['eax']
        if RNP_AEAD_OCB:
            AEADS += ['ocb']
        if RNP_AEAD_GCM:
            AEADS += ['gcm']
        AEAD_C = list_upto(CIPHERS, Encryption.RUNS)
        AEAD_M = list_upto(AEADS, Encryption.RUNS)
        AEAD_B = list_upto([None, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16], Encryption.RUNS)
        SIZES = Encryption.SIZES_R
        random.shuffle(SIZES)

        # Encrypt and decrypt cleartext using the AEAD
        for size, cipher, aead, bits, z in zip(SIZES, AEAD_C,
                                               AEAD_M, AEAD_B, Encryption.Z_R):
            if RNP_BOTAN_OCB_AV and (aead == 'ocb') and (size > 30000):
                continue
            # GnuPG has no GCM, and the bare --aead default is OCB only when available
            usegpg = GPG_AEAD and (aead != 'gcm') and (aead is not None or RNP_AEAD_OCB)
            rnp_sym_encryption_rnp_aead(size, cipher, z, [aead, bits], usegpg)

    def test_derive_ealg_deprecated_prefs(self):
        ''' The encryption cipher derivation used to rank the candidates by key
            size alone, so a recipient whose preferences list a deprecated cipher
            next to AES-128 got the deprecated one while the security rules were
            not in effect yet (the ranking fix keeps AES-128 in front). '''
        keydir = data_path('test_key_deprecated_prefs')
        ret, _, err = run_proc(RNPK, ['--homedir', RNPDIR, '--notty', '--import',
                                      os.path.join(keydir, 'dep-prefs-sec.asc')])
        self.assertEqual(ret, 0, 'failed to import the fixture key: ' + err)
        # the fixture secret key is not protected with a password
        gpg_import_secring(os.path.join(keydir, 'dep-prefs-sec.asc'))

        src, enc, dec = reg_workfiles('cleartext', '.txt', '.pgp', '.dec')
        pattern_text(src, 100)

        def session_key_cipher():
            # The cipher of a public-key encrypted message is not visible in the
            # packet dump, since it is inside the encrypted session key: GnuPG
            # prints it with the session key instead. 7 is AES-128, 2 is
            # TripleDES.
            ret, out, err = run_proc(GPG, ['--batch', '--pinentry-mode', 'loopback',
                                           '--homedir', GPGHOME, '--show-session-key',
                                           '--decrypt', '--output', dec, enc])
            self.assertEqual(ret, 0, 'GnuPG failed to decrypt the message: ' + err)
            self.assertRegex(err, r"gpg: session key: '7:")
            self.assertNotRegex(err, r"gpg: session key: '2:")
            compare_files(src, dec, GPG_DATA_DIFFERS)
            remove_files(dec)

        # The fixture key prefers [TripleDES, AES-128]. While the deprecated
        # ciphers are not yet insecure, TripleDES has the longer key, so only the
        # ranking keeps AES-128 in front.
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--current-time', '2024-09-01',
                                     '--encrypt', '--recipient', 'deprecated-prefs@rnp',
                                     '--output', enc, src])
        self.assertEqual(ret, 0, 'failed to encrypt: ' + err)
        session_key_cipher()

        # with the security rules in effect the deprecated ciphers are dropped
        # before the ranking, so AES-128 is the answer as well. Pin the time
        # inside the fixture key's validity (it expires 2027-01-01), so the
        # time-machine offsets do not expire the recipient key.
        remove_files(enc)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--current-time', '2025-01-01',
                                     '--encrypt', '--recipient',
                                     'deprecated-prefs@rnp', '--output', enc, src])
        self.assertEqual(ret, 0, 'failed to encrypt: ' + err)
        session_key_cipher()
        remove_files(enc)
        clear_workfiles()

    def test_sym_encryption_aead_chunk_boundaries(self):
        '''
        Deterministic rnp -> GnuPG interop test for the AEAD chunk boundaries:
        encrypt with RNP using the AEAD v1 format with OCB and a small chunk
        size, then decrypt each message with GnuPG and compare the plaintext
        '''
        if not RNP_AEAD_OCB:
            self.skipTest('AEAD-OCB is not available for RNP - skipping.')
        if not GPG_AEAD_OCB:
            self.skipTest('AEAD-OCB is not available for GnuPG - skipping.')
        # The AEAD chunk size is 2^(6 + bits) bytes, so the smallest chunk is
        # 64 bytes and a short message already spans several of them (#2274)
        CHUNK_BITS = 0
        chunk = 1 << (6 + CHUNK_BITS)
        # The AEAD-encrypted data packet: 19 octets of the header (the version, the
        # cipher, the mode, the chunk size and the 15-octet IV), then the encrypted
        # chunks with an authentication tag each, then the tag of the final chunk
        PKT_HDR = 19
        TAG = 16
        CIPHERS = {'AES128': r'symmetric algorithm: 7 \(AES-128\)'}
        if RNP_BACKEND != 'openssl':
            # the OpenSSL backend supports OCB with AES only
            CIPHERS['CAMELLIA128'] = r'symmetric algorithm: 11 \(Camellia-128\)'
        src, dst, enc = reg_workfiles('cleartext', '.txt', '.rnp', '.enc')

        def tag20_len(cipher):
            # Make sure the AEAD v1 format with OCB and the requested chunk size was
            # actually used, instead of a silently changed default, and return the
            # length of the AEAD-encrypted data packet
            ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', enc])
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*AEAD\-encrypted data packet.*version: 1.*' +
                             CIPHERS[cipher] + r'.*aead algorithm: 2 \(OCB\).*chunk size: ' +
                             str(CHUNK_BITS) + r'.*$')
            m = re.search(r'\(tag 20, len (\d+)\)', out)
            self.assertIsNotNone(m, out)
            return int(m.group(1))

        # The encrypted payload starts with a literal data packet, whose header size
        # depends on the build (the file name is left out with the crypto refresh
        # only), so it is measured instead of being assumed
        pattern_text(src, 1)
        rnp_encrypt_file_ex(src, enc, None, [PASSWORD], ['ocb', CHUNK_BITS], 'AES128',
                            [None, 0])
        # a single byte is a single chunk
        lit_hdr = tag20_len('AES128') - PKT_HDR - 1 - 2 * TAG
        remove_files(enc)
        self.assertGreaterEqual(lit_hdr, 6)

        # Land the final chunk exactly on, just below and just above a chunk boundary
        for cipher in CIPHERS:
            for payload in (chunk - 1, chunk, chunk + 1, 2 * chunk - 1, 2 * chunk,
                            2 * chunk + 1):
                size = payload - lit_hdr
                chunks = (payload + chunk - 1) // chunk
                # the length is asserted, so the alignment cannot silently drift
                expected_len = PKT_HDR + payload + TAG * (chunks + 1)
                pattern_text(src, size)
                # Leave the data uncompressed, so the length of the encrypted
                # payload follows the length of the plaintext
                rnp_encrypt_file_ex(src, enc, None, [PASSWORD], ['ocb', CHUNK_BITS],
                                    cipher, [None, 0])
                self.assertEqual(tag20_len(cipher), expected_len)
                # Decrypt the message with RNP
                rnp_decrypt_file(enc, dst)
                compare_files(src, dst, RNP_DATA_DIFFERS)
                remove_files(dst)
                # Decrypt the message with GnuPG
                gpg_decrypt_file(enc, dst, PASSWORD)
                compare_files(src, dst, GPG_DATA_DIFFERS)
                remove_files(dst, enc)
        clear_workfiles()

    def test_sym_encryption_aead_def_mode(self):
        if not RNP_AEAD:
            self.skipTest('AEAD is not available for RNP - skipping.')

        src, enc = reg_workfiles('cleartext', '.txt', '.enc')
        random_text(src, 20000)
        # Check that the default is OCB when available, and GCM otherwise
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', enc, '--aead', '-z', '0', '-c', src])
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', enc])
        self.assertEqual(ret, 0)
        if RNP_AEAD_OCB:
            self.assertRegex(out, r'(?s)^.*AEAD\-encrypted data packet.*aead algorithm: 2 \(OCB\)')
        else:
            self.assertRegex(out, r'(?s)^.*AEAD\-encrypted data packet.*aead algorithm: 3 \(GCM\)')
        # Try to use EAX and see whether there is a warning
        remove_files(enc)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', enc, '--aead=eax', '-z', '0', '-c', src])
        if RNP_AEAD_EAX:
            self.assertEqual(ret, 0)
            self.assertRegex(err, r'(?s)^.*rnp_op_encrypt_set_aead.*rnp.cpp.*Warning! EAX mode is deprecated and should not be used')
        else:
            self.assertEqual(ret, 1)
            self.assertRegex(err, r'(?s)^.*Invalid AEAD algorithm: EAX')

    def test_sym_encrypted__rnp_aead_botan_crash(self):
        if RNP_BOTAN_OCB_AV:
            return
        if not RNP_AEAD_OCB:
            self.skipTest('AEAD-OCB is not available for RNP - skipping.')
        dst, = reg_workfiles('cleartext', '.txt')
        rnp_decrypt_file(data_path('test_messages/message.aead-windows-issue'), dst)
        remove_files(dst)
        rnp_decrypt_file(data_path('test_messages/message.aead-windows-issue2'), dst)
        remove_files(dst)

    def test_aead_chunk_edge_cases(self):
        if not RNP_AEAD:
            self.skipTest('AEAD is not available for RNP - skipping.')
        src, dst, enc = reg_workfiles('cleartext', '.txt', '.rnp', '.enc')
        # Cover lines from src_skip() where > 16 bytes must be skipped
        random_text(src, 1001)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', enc, '--aead=eax', '--aead-chunk-bits', '2', '-z', '0', '-c', src])
        if RNP_AEAD_EAX:
            self.assertEqual(ret, 0)
            rnp_decrypt_file(enc, dst)
            remove_files(dst, enc)
        else:
            self.assertEqual(ret, 1)
            self.assertRegex(err, r'(?s)^.*Invalid AEAD algorithm: EAX')
        # Check non-AES AEAD mode
        aead_opt = '--aead=ocb' if RNP_AEAD_OCB else '--aead=gcm'
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', enc, '--cipher', 'CAMELLIA192', aead_opt, '--aead-chunk-bits', '2', '-z', '0', '-c', src])
        if RNP_BACKEND == 'openssl':
            self.assertEqual(ret, 1)
            self.assertRegex(
                err, r'(?s)^.*Only AES with the OCB or GCM mode is supported by the OpenSSL backend')
        else:
            self.assertEqual(ret, 0)
            rnp_decrypt_file(enc, dst)
            remove_files(dst, enc)
        # Check the default (AES) AEAD mode
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', enc, '--aead', '--aead-chunk-bits', '2', '-z', '0', '-c', src])
        self.assertEqual(ret, 0)
        rnp_decrypt_file(enc, dst)
        remove_files(src, dst, enc)
        # Cover case with AEAD chunk start on the data end
        random_text(src, 1002)
        if RNP_AEAD_EAX:
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', enc, '--aead=eax', '--aead-chunk-bits', '2', '-z', '0', '-c', src])
            self.assertEqual(ret, 0)
            rnp_decrypt_file(enc, dst)
            remove_files(dst, enc)
        if RNP_AEAD:
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', enc, '--aead-chunk-bits', '2', '-z', '0', '-c', src])
            self.assertEqual(ret, 0)
            rnp_decrypt_file(enc, dst)
        remove_files(src, dst, enc)

    def fill_aeads(self, runs):
        aead = [None]
        if RNP_AEAD:
            aead += [[None]]
        if RNP_AEAD_EAX:
            aead += [['eax']]
        if RNP_AEAD_OCB:
            aead += [['ocb']]
        if RNP_AEAD_GCM:
            aead += [['gcm']]
        return list_upto(aead, runs)

    def gpg_supports(self, aead):
        if (aead == ['eax']) and not GPG_AEAD_EAX:
            return False
        if (aead == ['ocb']) and not GPG_AEAD_OCB:
            return False
        # GnuPG has no GCM
        if aead == ['gcm']:
            return False
        # the bare --aead default is OCB only when OCB is available
        if (aead == [None]) and (not GPG_AEAD_OCB or not RNP_AEAD_OCB):
            return False
        return True

    def test_encryption_multiple_recipients(self):
        USERIDS = ['key1@rnp', 'key2@rnp', 'key3@rnp']
        KEYPASS = ['key1pass', 'key2pass', 'key3pass']
        PASSWORDS = ['password1', 'password2', 'password3']
        # Generate multiple keys and import to GnuPG
        for uid, pswd in zip(USERIDS, KEYPASS):
            rnp_genkey_rsa(uid, 3072, pswd)

        gpg_import_pubring()
        gpg_import_secring()

        KEYPSWD = tuple((t1, t2) for t1 in range(len(USERIDS) + 1)
                        for t2 in range(len(PASSWORDS) + 1))
        KEYPSWD = list_upto(KEYPSWD, Encryption.RUNS)
        AEADS = self.fill_aeads(Encryption.RUNS)

        src, dst, dec = reg_workfiles('cleartext', '.txt', '.rnp', '.dec')
        # Generate random file of required size
        random_text(src, 65500)

        for kpswd, aead in zip(KEYPSWD, AEADS):
            keynum, pswdnum = kpswd
            if (keynum == 0) and (pswdnum == 0):
                continue
            uids = USERIDS[:keynum] if keynum else None
            pswds = PASSWORDS[:pswdnum] if pswdnum else None

            rnp_encrypt_file_ex(src, dst, uids, pswds, aead)

            # Decrypt file with each of the keys, we have different password for each key
            # For CFB mode there is ~5% probability that GnuPG will attempt to decrypt
            # message's SESK with a wrong password, see T3795 on dev.gnupg.org
            first_pass = aead is None and ((pswdnum > 1) or ((pswdnum == 1) and (keynum > 0)))
            try_gpg = self.gpg_supports(aead)
            for pswd in KEYPASS[:keynum]:
                if not first_pass and try_gpg:
                    gpg_decrypt_file(dst, dec, pswd)
                    gpg_agent_clear_cache()
                    remove_files(dec)
                rnp_decrypt_file(dst, dec, password='\n'.join([pswd] * 5))
                remove_files(dec)

            # Decrypt file with each of the passwords (with gpg only first password is checked)
            if first_pass and try_gpg:
                gpg_decrypt_file(dst, dec, PASSWORDS[0])
                gpg_agent_clear_cache()
                remove_files(dec)

            for pswd in PASSWORDS[:pswdnum]:
                if not first_pass and try_gpg:
                    gpg_decrypt_file(dst, dec, pswd)
                    gpg_agent_clear_cache()
                    remove_files(dec)
                rnp_decrypt_file(dst, dec, password='\n'.join([pswd] * 5))
                remove_files(dec)

            remove_files(dst, dec)

        clear_workfiles()

    def test_encryption_and_signing(self):
        USERIDS = ['enc-sign1@rnp', 'enc-sign2@rnp', 'enc-sign3@rnp']
        KEYPASS = ['encsign1pass', 'encsign2pass', 'encsign3pass']
        PASSWORDS = ['password1', 'password2', 'password3']
        AEAD_C = list_upto(rnp_supported_ciphers(True), Encryption.RUNS)
        # Generate multiple keys and import to GnuPG
        for uid, pswd in zip(USERIDS, KEYPASS):
            rnp_genkey_rsa(uid, 3072, pswd)

        gpg_import_pubring()
        gpg_import_secring()

        SIGNERS = list_upto(range(1, len(USERIDS) + 1), Encryption.RUNS)
        KEYPSWD = tuple((t1, t2) for t1 in range(1, len(USERIDS) + 1)
                        for t2 in range(len(PASSWORDS) + 1))
        KEYPSWD = list_upto(KEYPSWD, Encryption.RUNS)
        AEADS = self.fill_aeads(Encryption.RUNS)
        ZS = list_upto([None, [None, 0]], Encryption.RUNS)

        src, dst, dec = reg_workfiles('cleartext', '.txt', '.rnp', '.dec')
        # Generate random file of required size
        random_text(src, 65500)

        for i in range(0, Encryption.RUNS):
            signers = USERIDS[:SIGNERS[i]]
            signpswd = KEYPASS[:SIGNERS[i]]
            keynum, pswdnum = KEYPSWD[i]
            recipients = USERIDS[:keynum]
            passwords = PASSWORDS[:pswdnum]
            aead = AEADS[i]
            z = ZS[i]
            cipher = AEAD_C[i]
            first_pass = aead is None and ((pswdnum > 1) or ((pswdnum == 1) and (keynum > 0)))
            try_gpg = self.gpg_supports(aead)

            rnp_encrypt_and_sign_file(src, dst, recipients, passwords, signers,
                                      signpswd, aead, cipher, z)
            # Decrypt file with each of the keys, we have different password for each key
            for pswd in KEYPASS[:keynum]:
                if not first_pass and try_gpg:
                    gpg_decrypt_file(dst, dec, pswd)
                    gpg_agent_clear_cache()
                    remove_files(dec)
                rnp_decrypt_file(dst, dec, password='\n'.join([pswd] * 5))
                remove_files(dec)

            # GPG decrypts only with first password, see T3795
            if first_pass and try_gpg:
                gpg_decrypt_file(dst, dec, PASSWORDS[0])
                gpg_agent_clear_cache()
                remove_files(dec)

            # Decrypt file with each of the passwords
            for pswd in PASSWORDS[:pswdnum]:
                if not first_pass and try_gpg:
                    gpg_decrypt_file(dst, dec, pswd)
                    gpg_agent_clear_cache()
                    remove_files(dec)
                rnp_decrypt_file(dst, dec, password='\n'.join([pswd] * 5))
                remove_files(dec)

            remove_files(dst, dec)

    def verify_pqc_algo_ui_nb_to_algo_ui_str(self, stdout: str, algo_ui_exp_strs) -> None:
        stdout_lines = stdout.split('\n')
        for expected_line in algo_ui_exp_strs:
            found_this_entry: bool = False
            for line in stdout_lines:
                # compare ignore whitespaces and tabs:
                re_patt_for_algo = r'[^\t ]'
                char_list_expected = [c for c in expected_line if re.match(re_patt_for_algo, c)]
                char_list_actual = [c for c in line if re.match(re_patt_for_algo, c)]
                if char_list_expected == char_list_actual:
                    found_this_entry = True
                    break

            if not found_this_entry:
                raise RuntimeError("did not match the expected UI choice for algorithm: " + expected_line)

    def test_encryption_and_signing_pqc(self):
        if not RNP_PQC:
            return

        # we distinguish between PQC-only (no Crypto Refresh) and PQC with Crypto Refresh
        RNPDIR_PQC = RNPDIR
        algo_ui_exp_strs = []
        USERIDS = []
        ALGO = []
        ALGO_PARAM = []
        if RNP_CRYPTO_REFRESH:
            RNPDIR_PQC += 'PQC_CR'
            algo_ui_exp_strs = ["(24) Ed25519 + X25519 + (ML-KEM-768 + X25519)",
                                "(25) (ML-DSA-65 + Ed25519) + (ML-KEM-768 + X25519)",
                                "(26) (ML-DSA-87 + Ed448) + (ML-KEM-1024 + X448)",
                                "(27) (ML-DSA-65 + ECDSA-NIST-P-384) + (ML-KEM-768 + ECDH-NIST-P-384)",
                                "(28) (ML-DSA-87 + ECDSA-NIST-P-521) + (ML-KEM-1024 + ECDH-NIST-P-521)",
                                "(29) (ML-DSA-65 + ECDSA-brainpoolP384r1) + (ML-KEM-768 + ECDH-brainpoolP384r1)",
                                "(30) (ML-DSA-87 + ECDSA-brainpoolP512r1) + (ML-KEM-1024 + ECDH-brainpoolP512r1)",
                                "(31) SLH-DSA-SHAKE-128f + (ML-KEM-768 + X25519)",
                                "(32) SLH-DSA-SHAKE-128s + (ML-KEM-768 + X25519)",
                                "(33) SLH-DSA-SHAKE-256s + (ML-KEM-1024 + ECDH-NIST-P-521)"]

            USERIDS = [
                'enc-sign24@rnp',
                'enc-sign25@rnp',
                'enc-sign26@rnp',
                'enc-sign27@rnp',
                'enc-sign28@rnp',
                'enc-sign29@rnp',
                'enc-sign30@rnp',
                'enc-sign31@rnp',
                'enc-sign32@rnp',
                'enc-sign33@rnp',
                'enc-sign34@rnp']
            ALGO = [24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34]
            ALGO_PARAM = [None, None, None, None, None, None, None, None, None, None, None]
        else:
            RNPDIR_PQC += 'PQC_ONLY'
            algo_ui_exp_strs = ["(34) EDDSA + ECDH + (ML-KEM-768 + X25519)"]

            USERIDS = ['enc-sign34@rnp']
            ALGO = [34]
            ALGO_PARAM = [None]

        os.mkdir(RNPDIR_PQC, 0o700)
        aead_list = []
        passwds = []
        for x in range(len(ALGO)):
            passwds.append('testpw' if x % 1 == 0 else '')
        for x in range(len(ALGO)):
            aead_list.append(None if x % 3 == 0 else ('ocb' if x % 3 == 1 else ('eax' if RNP_AEAD_EAX else 'ocb')))
        if any(len(USERIDS) != len(x) for x in [ALGO, ALGO_PARAM]):
            raise RuntimeError("test_encryption_and_signing_pqc: internal error: lengths of test data arrays matching")
        # Generate multiple keys and import to GnuPG
        verified_algo_nums = False
        for uid, algo, param, passwd in zip(USERIDS, ALGO, ALGO_PARAM, passwds):
            stdout = rnp_genkey_pqc(uid, algo, RNPDIR_PQC, param, passwd)
            if not verified_algo_nums:
                self.verify_pqc_algo_ui_nb_to_algo_ui_str(stdout, algo_ui_exp_strs)
                verified_algo_nums = True

        src, dst, dec = reg_workfiles('cleartext', '.txt', '.rnp', '.dec')
        # Generate random file of required size
        random_text(src, 65500)

        for i in range(0, len(USERIDS)):
            signers = [USERIDS[i]]
            # signpswd = KEYPASS[:SIGNERS[i]]
            # keynum, pswdnum = KEYPSWD[i]
            recipients = [USERIDS[i]]
            passwords = []  # SKESK for v6 not yet supported
            signerpws = [passwds[i]]

            rnp_encrypt_and_sign_file(src, dst, recipients, passwords, signers,
                                      signerpws, aead=[aead_list[i]], homedir=RNPDIR_PQC)
            # Decrypt file with each of the keys, we have different password for each key
            rnp_decrypt_file(dst, dec, password=passwds[i], homedir=RNPDIR_PQC)
            remove_files(dst, dec)

        clear_workfiles()
        shutil.rmtree(RNPDIR_PQC, ignore_errors=True)

    def test_pqc_list_packets_labels(self):
        if not (RNP_PQC and RNP_CRYPTO_REFRESH):
            return
        cases = [
            ('draft-ietf-openpgp-pqc/v6-mldsa-65-sample-pk.asc',
             ['ML-DSA-65 + Ed25519', 'ML-KEM-768 + X25519']),
            ('draft-ietf-openpgp-pqc/v6-mldsa-87-sample-pk.asc',
             ['ML-DSA-87 + Ed448', 'ML-KEM-1024 + X448']),
            ('draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary41-sub37.asc',
             ['ML-DSA-65 + NIST P-384', 'ML-KEM-768 + NIST P-384']),
            ('draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary42-sub38.asc',
             ['ML-DSA-87 + NIST P-521', 'ML-KEM-1024 + NIST P-521']),
        ]
        if RNP_BRAINPOOL:
            cases.extend([
                ('draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary43-sub39.asc',
                 ['ML-DSA-65 + brainpoolP384r1', 'ML-KEM-768 + brainpoolP384r1']),
                ('draft-ietf-openpgp-pqc-nist-bp-comp/pubkey-primary44-sub40.asc',
                 ['ML-DSA-87 + brainpoolP512r1', 'ML-KEM-1024 + brainpoolP512r1']),
            ])
        for rel, expected in cases:
            ret, out, err = run_proc(RNP, ['--list-packets', data_path(rel)])
            self.assertEqual(ret, 0, err)
            for label in expected:
                self.assertIn(label, out, f'{label} missing from --list-packets of {rel}')

    def test_pqc_keygen_non_interactive(self):
        if not (RNP_PQC and RNP_CRYPTO_REFRESH):
            return
        homedir = RNPDIR + '_pqc_cli_alg'
        os.mkdir(homedir, 0o700)
        try:
            uid = 'pqc-cli-alg@rnp'
            ret, out, err = run_proc(
                RNPK,
                ['--homedir', homedir, '--password', PASSWORD, '--notty',
                 '--userid', uid, '--alg', 'ML-DSA-65+ED25519',
                 '--sub-alg', 'ML-KEM-768+X25519', '--generate-key'])
            self.assertEqual(ret, 0, err)
            self.assertIn('ML-DSA-65+ED25519', out)
            self.assertIn('ML-KEM-768+X25519', out)
            src, dst, dec = reg_workfiles('pqc_cli_alg', '.txt', '.rnp', '.dec')
            random_text(src, 1024)
            rnp_encrypt_and_sign_file(src, dst, [uid], [], [uid], [PASSWORD],
                                      aead=['ocb'], homedir=homedir)
            rnp_decrypt_file(dst, dec, password=PASSWORD, homedir=homedir)
            compare_files(src, dec, RNP_DATA_DIFFERS)
            clear_workfiles()
        finally:
            shutil.rmtree(homedir, ignore_errors=True)

    def test_encryption_weird_userids_special_1(self):
        uid = WEIRD_USERID_SPECIAL_CHARS
        pswd = 'encSpecial1Pass'
        rnp_genkey_rsa(uid, 3072, pswd)
        # Encrypt
        src = data_path(MSG_TXT)
        dst, dec = reg_workfiles('weird_userids_special_1', '.rnp', '.dec')
        rnp_encrypt_file_ex(src, dst, [uid], None, None)
        # Decrypt
        rnp_decrypt_file(dst, dec, password=pswd)
        compare_files(src, dec, RNP_DATA_DIFFERS)
        clear_workfiles()

    def test_encryption_weird_userids_special_2(self):
        USERIDS = [WEIRD_USERID_SPACE, WEIRD_USERID_QUOTE, WEIRD_USERID_SPACE_AND_QUOTE, WEIRD_USERID_QUOTE_AND_SPACE]
        KEYPASS = ['encSpecial2Pass1', 'encSpecial2Pass2', 'encSpecial2Pass3', 'encSpecial2Pass4']
        # Generate multiple keys
        for uid, pswd in zip(USERIDS, KEYPASS):
            rnp_genkey_rsa(uid, 2048, pswd)
        # Encrypt to all recipients
        src = data_path(MSG_TXT)
        dst, dec = reg_workfiles('weird_userids_special_2', '.rnp', '.dec')
        rnp_encrypt_file_ex(src, dst, list(map(lambda uid: uid, USERIDS)), None, None)
        # Decrypt file with each of the passwords
        for pswd in KEYPASS:
            multiple_pass_attempts = (pswd + '\n') * len(KEYPASS)
            rnp_decrypt_file(dst, dec, password=multiple_pass_attempts)
            compare_files(src, dec, RNP_DATA_DIFFERS)
            remove_files(dec)
        # Cleanup
        clear_workfiles()

    def test_encryption_weird_userids_unicode(self):
        USERIDS_1 = [
            WEIRD_USERID_UNICODE_1, WEIRD_USERID_UNICODE_2]
        USERIDS_2 = [
            WEIRD_USERID_UNICODE_1, WEIRD_USERID_UNICODE_2]
        # The idea is to generate keys with USERIDS_1 and encrypt with USERIDS_2
        # (that differ only in case)
        # But currently Unicode case-insensitive search is not working,
        # so we're encrypting with exactly the same recipient
        KEYPASS = ['encUnicodePass1', 'encUnicodePass2']
        # Generate multiple keys
        for uid, pswd in zip(USERIDS_1, KEYPASS):
            rnp_genkey_rsa(uid, 3072, pswd)
        # Encrypt to all recipients
        src = data_path(MSG_TXT)
        dst, dec = reg_workfiles('weird_unicode', '.rnp', '.dec')
        rnp_encrypt_file_ex(src, dst, list(map(lambda uid: uid, USERIDS_2)), None, None)
        # Decrypt file with each of the passwords
        for pswd in KEYPASS:
            multiple_pass_attempts = (pswd + '\n') * len(KEYPASS)
            rnp_decrypt_file(dst, dec, password=multiple_pass_attempts)
            compare_files(src, dec, RNP_DATA_DIFFERS)
            remove_files(dec)
        # Cleanup
        clear_workfiles()

    def test_encryption_x25519(self):
        # Make sure that we support import and decryption using both tweaked and non-tweaked keys
        KEY_IMPORT = r'(?s)^.*' \
            r'sec.*255/EdDSA.*3176fc1486aa2528.*' \
            r'uid.*eddsa-25519-non-tweaked.*' \
            r'ssb.*255/ECDH.*950ee0cd34613dba.*$'
        BITS_MSG = r'(?s)^.*Warning: bits of 25519 secret key are not tweaked.*$'

        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path(KEY_25519_NOTWEAK_SEC)])
        self.assertEqual(ret, 0)
        self.assertRegex(out, KEY_IMPORT)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '-d', data_path(MSG_ES_25519)])
        self.assertEqual(ret, 0)
        self.assertRegex(err, BITS_MSG)
        self.assertRegex(err, r'(?s)^.*Signature\(s\) verified successfully.*$')
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', 'eddsa-25519-non-tweaked', '--force'])
        self.assertEqual(ret, 0)
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--import', data_path('test_key_edge_cases/key-25519-tweaked-sec.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, KEY_IMPORT)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '-d', data_path(MSG_ES_25519)])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, BITS_MSG)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--remove-key', 'eddsa-25519-non-tweaked', '--force'])
        self.assertEqual(ret, 0)
        # Due to issue in GnuPG it reports successful import of non-tweaked secret key in batch mode
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', data_path(KEY_25519_NOTWEAK_SEC)])
        self.assertEqual(ret, 0)
        # Older GnuPG versions fail to use the non-tweaked secret key, while newer ones tweak it for use and decrypt successfully
        ret, dec_out, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '-d', data_path(MSG_ES_25519)])
        if ret == 0:
            self.assertEqual(dec_out, file_text(data_path('test_messages/message.txt')))
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--yes', '--delete-secret-key', 'dde0ee539c017d2bd3f604a53176fc1486aa2528'])
        self.assertEqual(ret, 0)
        # Make sure GPG imports tweaked key and successfully decrypts message
        if not GPG_BROKEN_ECDH_IMPORT:
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import', data_path('test_key_edge_cases/key-25519-tweaked-sec.asc')])
            self.assertEqual(ret, 0)
            ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '-d', data_path(MSG_ES_25519)])
            self.assertEqual(ret, 0)
        # Generate
        pipe = pswd_pipe(PASSWORD)
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--pass-fd', str(pipe), '--userid',
                                    'eddsa_25519', '--generate-key', '--expert'], '22\n')
        os.close(pipe)
        self.assertEqual(ret, 0)
        # Export
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR, '--export', '--secret', 'eddsa_25519'])
        self.assertEqual(ret, 0)
        # Import key with GPG
        ret, out, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--import'], out)
        self.assertEqual(ret, 0)
        src, dst, dec = reg_workfiles('cleartext', '.txt', '.rnp', '.dec')
        # Generate random file of required size
        random_text(src, 1000)
        # Encrypt and sign with RNP
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR, '-es', '-r', 'eddsa_25519', '-u',
                                     'eddsa_25519', '--password', PASSWORD, src, '--output', dst, '--armor'])
        # Decrypt and verify with RNP
        rnp_decrypt_file(dst, dec, password='password')
        self.assertEqual(file_text(src), file_text(dec))
        remove_files(dec)
        # Decrypt and verify with GPG
        gpg_decrypt_file(dst, dec, 'password')
        self.assertEqual(file_text(src), file_text(dec))
        remove_files(dst, dec)
        # Encrypt and sign with GnuPG
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, '--always-trust', '-r', 'eddsa_25519',
                             '-u', 'eddsa_25519', '--output', dst, '-es', src])
        self.assertEqual(ret, 0)
        # Decrypt and verify with RNP
        rnp_decrypt_file(dst, dec, password='password')
        self.assertEqual(file_text(src), file_text(dec))
        # Encrypt/decrypt using the p256 key, making sure message is not displayed
        key = data_path('test_stream_key_load/ecc-p256-sec.asc')
        remove_files(dst, dec)
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-es', '-r', 'ecc-p256', '-u', 'ecc-p256', '--password', PASSWORD, src, '--output', dst])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, BITS_MSG)
        ret, _, err = run_proc(RNP, ['--keyfile', key, '-d', '--password', PASSWORD, dst, '--output', dec])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, BITS_MSG)
        # Cleanup
        clear_workfiles()

    def test_encryption_aead_defs(self):
        if not RNP_AEAD or not RNP_BRAINPOOL:
            self.skipTest('AEAD and/or Brainpool are not supported')
        # Encrypt with RNP
        pubkey = data_path(KEY_ALICE_SUB_PUB)
        src, enc, dec = reg_workfiles('cleartext', '.txt', '.enc', '.dec')
        random_text(src, 120000)
        ret, _, _ = run_proc(RNP, ['--keyfile', pubkey, '-z', '0', '-r', 'alice', '--aead', '-e', src, '--output', enc])
        self.assertEqual(ret, 0)
        # List packets
        ret, out, _ = run_proc(RNP, ['--list-packets', enc])
        self.assertEqual(ret, 0)
        aeadname = 'OCB' if RNP_AEAD_OCB else 'GCM'
        self.assertRegex(out, r'(?s)^.*tag 20, partial len.*AEAD-encrypted data packet.*version: 1.*AES-256.*' + aeadname + r'.*chunk size: 12.*')
        # Attempt to encrypt with too high AEAD bits value
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-r', 'alice', '--aead', '--aead-chunk-bits', '17', '-e', src, '--output', enc])
        self.assertEqual(ret, 2)
        self.assertRegex(err, r'(?s)^.*Wrong argument value 17 for aead-chunk-bits, must be 0..16.*')
        # Attempt to encrypt with wrong AEAD bits value
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-r', 'alice', '--aead', '--aead-chunk-bits', 'banana', '-e', src, '--output', enc])
        self.assertEqual(ret, 2)
        self.assertRegex(err, r'(?s)^.*Wrong argument value banana for aead-chunk-bits, must be 0..16.*')
        # Attempt to encrypt with another wrong AEAD bits value
        ret, _, err = run_proc(RNP, ['--keyfile', pubkey, '-r', 'alice', '--aead', '--aead-chunk-bits', '5banana', '-e', src, '--output', enc])
        self.assertEqual(ret, 2)
        self.assertRegex(err, r'(?s)^.*Wrong argument value 5banana for aead-chunk-bits, must be 0..16.*')
        clear_workfiles()

    def test_unwrap_stream_layers(self):
        src, signed, enc, layer1, layer2, dec = reg_workfiles(
            'unwrap', '.txt', '.signed', '.pgp', '.comp', '.signed2', '.out')
        with open(src, 'w+') as f:
            f.write('Nested OpenPGP layers')
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD,
                                     '--sign', '-z', '0', src, '--output', signed])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--no-wrap', '-z', '1',
                                     '--encrypt', '-r', KEY_ENCRYPT, signed, '--output', enc])
        self.assertEqual(ret, 0, err)
        # First unwrap decrypts only, leaving the compressed packet stream
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD,
                                     '--decrypt', '--unwrap', enc, '--output', layer1])
        self.assertEqual(ret, 0, err)
        ret, out, err = run_proc(RNP, ['--list-packets', layer1])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'^:off 0: packet header 0x[0-9a-f]+ \(tag 8,')
        # Second unwrap decompresses only, leaving the signed packet stream
        ret, _, err = run_proc(RNP, ['--decrypt', '--unwrap', layer1, '--output', layer2])
        self.assertEqual(ret, 0, err)
        ret, out, err = run_proc(RNP, ['--list-packets', layer2])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'^:off 0: packet header 0x[0-9a-f]+ \(tag 4,')
        self.assertRegex(out, r'One-pass signature packet')
        self.assertRegex(out, r'Literal data packet')
        # Third unwrap verifies the signature and outputs the literal contents
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--decrypt', '--unwrap',
                                       layer2, '--output', dec])
        self.assertEqual(ret, 0, err)
        self.assertRegex(err, RE_RNP_GOOD_SIGNATURE)
        self.assertEqual(file_text(dec), file_text(src))
        clear_workfiles()

    def test_encryption_no_wrap(self):
        src, sig, enc, dec = reg_workfiles('cleartext', '.txt', '.sig', '.enc', '.dec')
        random_text(src, 2000)
        # Sign with GnuPG
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', PASSWORD, '-u', KEY_ENCRYPT, '--output', sig, '-s', src])
        # Additionally encrypt with RNP
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR, '-r', 'dummy1@rnp', '--no-wrap', '-e', sig, '--output', enc])
        self.assertEqual(ret, 0)
        # List packets
        ret, out, err = run_proc(GPG, ['--batch', '--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', PASSWORD, '--list-packets', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*gpg: encrypted with .*dummy1@rnp.*')
        self.assertRegex(out, r'(?s)^.*:pubkey enc packet: version 3.*:encrypted data packet:.*mdc(_method)?: 2.*'
                              r':onepass_sig packet:.*:literal data packet.*:signature packet.*')
        # Decrypt with GnuPG
        ret, _, err = run_proc(GPG, ['--batch', '--homedir', GPGHOME, GPG_LOOPBACK, '--passphrase', PASSWORD, '--output', dec, '-d', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*gpg: encrypted with .*dummy1@rnp.*gpg: Good signature from "encryption@rnp".*')
        self.assertEqual(file_text(dec), file_text(src))
        remove_files(dec)
        # Decrypt with RNP
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--password', PASSWORD, '--output', dec, '-d', enc])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature.*uid\s+encryption@rnp.*Signature\(s\) verified successfully.*')
        self.assertEqual(file_text(dec), file_text(src))
        clear_workfiles()

    def test_aead_eax_botan35_decryption(self):
        # Artifact which was obtained from tests used EAX + Twofish
        if not RNP_AEAD_EAX or not RNP_TWOFISH:
            self.skipTest('AEAD-EAX is not supported')
        # See issue #2245 for the details
        [dec] = reg_workfiles('cleartext', '.txt')
        EAXSRC = data_path('test_messages/cleartext.rnp-aead-eax')
        # Decrypt and verify AEAD-EAX encrypted message by RNP
        ret, _, _ = run_proc(RNP, ['--keyfile', data_path('test_messages/seckey-aead-eax.gpg'), '--password', 'encsign1pass', '-d', EAXSRC, '--output', dec])
        self.assertEqual(ret, 0)
        remove_files(dec)
        # Decrypt it using the password
        ret, _, _ = run_proc(RNP, ['--keyfile', data_path('test_messages/pubkey-aead-eax.gpg'), '--password', 'password1', '-d', EAXSRC, '--output', dec])
        self.assertEqual(ret, 0)
        clear_workfiles()

    def test_sm2_encryption_signing(self):
        if not RNP_SM2:
            self.skipTest('SM2 is not supported or disabled')
        RNPDIR2 = RNPDIR + '2'
        os.mkdir(RNPDIR2, 0o700)
        # Import public key
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_stream_key_load/sm2-pub.asc')])
        self.assertEqual(ret, 0)
        # Check listing
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--list-keys'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)2 keys found.*pub\s+SM2 256.*3a14 3c16 95ae 14c9.*sm2\-key.*sub\s+SM2 256.*75ca 025d 13c1 c512.*')
        # Validate signature
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '-v', data_path('test_messages/message.txt.signed-sm2')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)Good signature made.*using SM2 key 3a143c1695ae14c9.*')
        # Import secret key
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_stream_key_load/sm2-sec.asc')])
        self.assertEqual(ret, 0)
        # Check listing
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--list-keys', '--secret'])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)2 keys found.*sec\s+SM2 256.*3a14 3c16 95ae 14c9.*sm2\-key.*ssb\s+SM2 256.*75ca 025d 13c1 c512.*')
        # Decrypt encrypted file
        ret, out, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-d', data_path('test_messages/message.txt.enc-sm2')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)This is test message to be.*')
        # Decrypt and verify file
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-d', data_path('test_messages/message.txt.enc-signed-sm2')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)This is test message to be.*')
        self.assertRegex(err, r'(?s)Good signature made.*using SM2 key 3a143c1695ae14c9.*')
        shutil.rmtree(RNPDIR2, ignore_errors=True)

    def test_sm2_key_generation_operations(self):
        '''
        Generate an SM2 key pair via the expert mode and run the encryption and
        signing operations with the freshly generated key
        '''
        if not RNP_SM2:
            self.skipTest('SM2 is not supported or disabled')
        rnpdir2 = RNPDIR + '2'
        shutil.rmtree(rnpdir2, ignore_errors=True)
        os.mkdir(rnpdir2, 0o700)
        try:
            SM2_UID = 'sm2_generated@rnp'
            # Generate an SM2 primary key with an SM2 encryption subkey (menu option 99)
            ret, _, err = run_proc(RNPK, ['--homedir', rnpdir2, '--password', PASSWORD,
                                          '--notty', '--userid', SM2_UID,
                                          '--generate-key', '--expert'], '99\n')
            self.assertEqual(ret, 0, KEY_GEN_FAILED)
            # Both the primary key and the subkey must be SM2 ones
            ret, out, _ = run_proc(RNPK, ['--homedir', rnpdir2, '--list-keys'])
            self.assertEqual(ret, 0, KEY_LIST_FAILED)
            self.assertRegex(out, r'(?s)2 keys found.*pub\s+SM2 256.*' + SM2_UID +
                             r'.*sub\s+SM2 256.*')
            # The SM2 key material is signed with the SM3 hash
            params = ['--homedir', rnpdir2, '--list-packets',
                      os.path.join(rnpdir2, PUBRING)]
            ret, out, _ = run_proc(RNP, params)
            self.assertEqual(ret, 0)
            self.assertRegex(out, r'(?s)^.*public key algorithm: 99 \(SM2\).*')
            self.assertRegex(out, r'(?s)^.*hash algorithm: 105 \(SM3\).*')
            # Encrypt to the generated key and decrypt the message back
            src, enc, dec = reg_workfiles('cleartext', '.txt', '.sm2', '.rnp')
            random_text(src, 1000)
            rnp_encrypt_file_ex(src, enc, [SM2_UID], None, homedir=rnpdir2)
            rnp_decrypt_file(enc, dec, homedir=rnpdir2)
            compare_files(src, dec, RNP_DATA_DIFFERS)
            remove_files(enc, dec)
            # Sign with the generated key and verify the signature
            rnp_sign_file(src, enc, [SM2_UID], [PASSWORD], homedir=rnpdir2)
            rnp_verify_file(enc, dec, SM2_UID, homedir=rnpdir2)
            compare_files(src, dec, RNP_DATA_DIFFERS)
            remove_files(src, enc, dec)
        finally:
            shutil.rmtree(rnpdir2, ignore_errors=True)

    def test_sm4_encryption(self):
        '''
        Encrypt and decrypt the data with SM4, the symmetric cipher of the SM2 suite
        '''
        if not RNP_SM4:
            self.skipTest('SM4 is not supported or disabled')
        src, dst, enc = reg_workfiles('cleartext', '.txt', '.rnp', '.enc')
        pattern_text(src, 5000)
        # SM4 with the classic CFB mode, in the binary and armored envelopes
        for armor in [False, True]:
            rnp_encrypt_file_ex(src, enc, None, [PASSWORD], None, 'SM4', None, armor)
            rnp_decrypt_file(enc, dst)
            compare_files(src, dst, RNP_DATA_DIFFERS)
            remove_files(dst, enc)
        # SM4 has a 128-bit block, so it can be used with the AEAD mode as well.
        # GnuPG has no SM4, so the message is decrypted with RNP only.
        # The OpenSSL backend supports OCB with AES only.
        if RNP_AEAD_OCB and RNP_BACKEND != 'openssl':
            rnp_encrypt_file_ex(src, enc, None, [PASSWORD], ['ocb', 8], 'SM4')
            rnp_decrypt_file(enc, dst)
            compare_files(src, dst, RNP_DATA_DIFFERS)
            remove_files(dst, enc)
        clear_workfiles()

    def test_decrypt_signonly_key(self):
        ret, _, err = run_proc(RNP, ['--keyfile', data_path('test_messages/key-rsas-rsae.asc'), '--decrypt', data_path('test_messages/message-encrypted-rsas.txt.pgp')])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*failed to obtain decrypting key or password.*')

    def test_encryption_cek(self):
        RNPDIR2 = RNPDIR + '2'
        os.mkdir(RNPDIR2, 0o700)
        GPGHOME2 = GPGHOME + '2'
        GPGDIR2 = GPGDIR + '2'
        os.mkdir(GPGDIR2, 0o700)
        # Generate default key
        ret, _, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--generate', '--userid', 'test_cek', '--password', PASSWORD])
        self.assertEqual(ret, 0)
        # Import key by GnuPG
        ret, _, _ = run_proc(GPG, ['--batch', '--homedir', GPGHOME2, GPG_LOOPBACK, '--passphrase', PASSWORD, '--import', RNPDIR2 + '/secring.gpg'])
        # Encrypt some data
        src, enc = reg_workfiles('cleartext', '.txt', '.enc')
        random_text(src, 2000)
        pattern = re.compile(r'(?s)gpg: encrypted with.*test_cek.*session key: \'[\d]+:([0-9A-F]{64})\'.*')
        keys = set()

        for _ in range(10):
            ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR2, '-r', 'test_cek', '-e', src, '--overwrite', '--output', enc])
            self.assertEqual(ret, 0)
            # Use a real file for output: newer GnuPG versions write to a temporary
            # '<output>.part' file first, which fails for /dev/null.
            ret, _, err = run_proc(GPG, ['--batch', '--homedir', GPGHOME2, '--show-session-key', GPG_LOOPBACK, '--passphrase', PASSWORD, '--output', enc + '.dec', '-d', enc])
            self.assertEqual(ret, 0)
            os.remove(enc + '.dec')
            m = pattern.match(err)
            self.assertTrue(m)
            key = m.group(1)
            self.assertNotIn(key, keys)
            keys.add(key)

        shutil.rmtree(RNPDIR2, ignore_errors=True)
        shutil.rmtree(GPGDIR2, ignore_errors=True)


class Compression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Compression is currently implemented only for encrypted messages
        rnp_genkey_rsa(KEY_ENCRYPT)
        rnp_genkey_rsa(KEY_SIGN_GPG)
        gpg_import_pubring()
        gpg_import_secring()

    @classmethod
    def tearDownClass(cls):
        clear_keyrings()

    def tearDown(self):
        clear_workfiles()

    def test_rnp_compression(self):
        runs = 30
        levels = list_upto([None, 0, 2, 4, 6, 9], runs)
        algos = [None, 'zip', 'zlib', 'bzip2']
        if not RNP_BZIP2:
            algos.remove('bzip2')
        algosrnp = list_upto(algos, runs)
        sizes = list_upto([20, 1000, 5000, 15000, 250000], runs)

        for level, algo, size in zip(levels, algosrnp, sizes):
            z = [algo, level]
            gpg_to_rnp_encryption(size, None, z)
            file_encryption_rnp_to_gpg(size, z)
            rnp_signing_gpg_to_rnp(size, z)

    def test_rnp_compression_corner_cases(self):
        shutil.rmtree(RNPDIR)
        shutil.copytree(data_path(KEYRING_DIR_5), RNPDIR)
        gpg_import_pubring()
        gpg_import_secring()

        src = data_path('test_compression/cleartext-z-bz.txt')
        algosrnp = [None, 'zip', 'zlib', 'bzip2']
        if not RNP_BZIP2:
            algosrnp.remove('bzip2')

        for algo in algosrnp:
            z = [algo, None]
            dst, enc = reg_workfiles('cleartext', '.gpg', '.rnp')
            # Encrypt cleartext file with RNP
            rnp_encrypt_file_ex(src, enc, [], None, None, None, z, False)

            # Decrypt encrypted file with GPG
            if not GPG_BROKEN_ECDH_IMPORT:
                gpg_decrypt_file(enc, dst, PASSWORD)
                compare_files(src, dst, GPG_DATA_DIFFERS)
                remove_files(dst)
            # Decrypt encrypted file with RNP
            rnp_decrypt_file(enc, dst)
            compare_files(src, dst, RNP_DATA_DIFFERS)
            remove_files(enc, dst)
            clear_workfiles()


class SignDefault(unittest.TestCase):
    '''
        Things to try later:
        - different public key algorithms
        - different hash algorithms where applicable
        - cleartext signing/verification
        - detached signing/verification
    '''
    # Message sizes to be tested
    SIZES = [20, 1000, 5000, 20000, 150000, 1000000]

    @classmethod
    def setUpClass(cls):
        # Generate keypair in RNP
        rnp_genkey_rsa(KEY_SIGN_RNP)
        rnp_genkey_rsa(KEY_SIGN_GPG)
        gpg_import_pubring()
        gpg_import_secring()

    @classmethod
    def tearDownClass(cls):
        clear_keyrings()

    def setUp(self):
        os.mkdir(RNPDIR2, 0o700)

    def tearDown(self):
        clear_workfiles()
        shutil.rmtree(RNPDIR2, ignore_errors=True)

    # TODO: This script should generate one test case per message size.
    #       Not sure how to do it yet
    def test_rnp_to_gpg_default_key(self):
        for size in Sign.SIZES:
            rnp_signing_rnp_to_gpg(size)
            rnp_detached_signing_rnp_to_gpg(size)
            rnp_cleartext_signing_rnp_to_gpg(size)

    def test_gpg_to_rnp_default_key(self):
        for size in Sign.SIZES:
            rnp_signing_gpg_to_rnp(size)
            rnp_detached_signing_gpg_to_rnp(size)
            rnp_detached_signing_gpg_to_rnp(size, True)
            rnp_cleartext_signing_gpg_to_rnp(size)

    def test_rnp_multiple_signers(self):
        USERIDS = ['sign1@rnp', 'sign2@rnp', 'sign3@rnp']
        KEYPASS = ['sign1pass', 'sign2pass', 'sign3pass']

        # Generate multiple keys and import to GnuPG
        for uid, pswd in zip(USERIDS, KEYPASS):
            rnp_genkey_rsa(uid, 3072, pswd)

        gpg_import_pubring()
        gpg_import_secring()

        src, dst, sig, ver = reg_workfiles('cleartext', '.txt', '.rnp', EXT_SIG, '.ver')
        # Generate random file of required size
        random_text(src, 128000)

        for keynum in range(1, len(USERIDS) + 1):
            random_text(src, 128000)
            # Normal signing
            rnp_sign_file(src, dst, USERIDS[:keynum], KEYPASS[:keynum])
            gpg_verify_file(dst, ver)
            remove_files(ver)
            rnp_verify_file(dst, ver)
            remove_files(dst, ver)

            # Detached signing
            rnp_sign_detached(src, USERIDS[:keynum], KEYPASS[:keynum])
            gpg_verify_detached(src, sig)
            rnp_verify_detached(sig)
            remove_files(sig)

            # Cleartext signing (canonical input for GnuPG compatibility)
            random_text_canonical(src, 128000)
            rnp_sign_cleartext(src, dst, USERIDS[:keynum], KEYPASS[:keynum])
            gpg_verify_cleartext(dst)
            rnp_verify_cleartext(dst)
            remove_files(dst)

        clear_workfiles()

    def test_sign_weird_userids(self):
        USERIDS = [WEIRD_USERID_SPECIAL_CHARS, WEIRD_USERID_SPACE, WEIRD_USERID_QUOTE,
                   WEIRD_USERID_SPACE_AND_QUOTE, WEIRD_USERID_QUOTE_AND_SPACE,
                   WEIRD_USERID_UNICODE_1, WEIRD_USERID_UNICODE_2]
        KEYPASS = ['signUnicodePass1', 'signUnicodePass2', 'signUnicodePass3', 'signUnicodePass4',
                   'signUnicodePass5', 'signUnicodePass6', 'signUnicodePass7']

        # Generate multiple keys
        for uid, pswd in zip(USERIDS, KEYPASS):
            rnp_genkey_rsa(uid, 3072, pswd)

        gpg_import_pubring()
        gpg_import_secring()

        src, dst, sig, ver = reg_workfiles('cleartext', '.txt', '.rnp', EXT_SIG, '.ver')
        # Generate random file of required size
        random_text(src, 128000)

        for keynum in range(1, len(USERIDS) + 1):
            random_text(src, 128000)
            # Normal signing
            rnp_sign_file(src, dst, USERIDS[:keynum], KEYPASS[:keynum])
            gpg_verify_file(dst, ver)
            remove_files(ver)
            rnp_verify_file(dst, ver)
            remove_files(dst, ver)

            # Detached signing
            rnp_sign_detached(src, USERIDS[:keynum], KEYPASS[:keynum])
            gpg_verify_detached(src, sig)
            rnp_verify_detached(sig)
            remove_files(sig)

            # Cleartext signing (canonical input for GnuPG compatibility)
            random_text_canonical(src, 128000)
            rnp_sign_cleartext(src, dst, USERIDS[:keynum], KEYPASS[:keynum])
            gpg_verify_cleartext(dst)
            rnp_verify_cleartext(dst)
            remove_files(dst)

        clear_workfiles()

    def test_verify_bad_sig_class(self):
        ret, _, err = run_proc(RNP, ['--keyfile', data_path(KEY_ALICE_SEC), '--verify', data_path('test_messages/message.txt.signed-class19')])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Invalid document signature type: 19.*')
        self.assertNotRegex(err, r'(?s)^.*Good signature.*')
        self.assertRegex(err, r'(?s)^.*BAD signature.*Signature verification failure: 1 invalid signature')

    def test_dsa4096_key(self):
        src, dst, ver = reg_workfiles('cleartext', '.txt', '.rnp', '.ver')
        # Generate random file of required size
        random_text(src, 1000)

        # Make sure we can import a public key
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_stream_key_load/dsa4096-eg4096.pub.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, 2 new public keys.*')
        # OpenSSL cannot use DSA for signature operations at all. Since Botan 3.14
        # DSA keys are restricted to the FIPS 186-4 (L, N) size ranges, see
        # https://github.com/randombit/botan/pull/6039 - so the out-of-range
        # 4096-bit DSA key is imported, but is listed as invalid and cannot be
        # used for the signature operations below.
        if RNP_BACKEND != 'botan' or re.search(r'INVALID', out):
            self.assertRegex(out, r'(?s)^.*pub.*4096/DSA.*7146fc248bf7c656.*INVALID.*sub.*4096/ElGamal.*0e6f2feced5d0e7f.*')
            return
        self.assertRegex(out, r'(?s)^.*pub.*4096/DSA.*7146fc248bf7c656.*SC.*sub.*4096/ElGamal.*0e6f2feced5d0e7f.*')

        # Make sure we can verify signature
        ret, _, err = run_proc(RNP, ['--homedir', RNPDIR2, '--verify', data_path('test_messages/message.txt.signed-dsa4096')])
        self.assertEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*Good signature made.*4096/DSA.*7146fc248bf7c656.*')
        self.assertRegex(err, r'(?s)^.*Signature\(s\) verified successfully.*')
        # Make sure we can import a secret key
        ret, out, err = run_proc(RNPK, ['--homedir', RNPDIR2, '--import', data_path('test_stream_key_load/dsa4096-eg4096.sec.asc')])
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*sec.*4096/DSA.*7146fc248bf7c656.*SC.*ssb.*4096/ElGamal.*0e6f2feced5d0e7f.*')
        self.assertRegex(err, r'(?s)^.*Import finished: 2 keys processed, .*2 new secret keys.*')
        # Make sure we can sign with it
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--password', PASSWORD, '-u', 'dsa4096', '--sign', src, '--output', dst])
        self.assertEqual(ret, 0)
        ret, _, _ = run_proc(RNP, ['--homedir', RNPDIR2, '--verify', dst, '--output', ver])
        self.assertEqual(ret, 0)
        # Make sure we can add subkey
        ret, out, _ = run_proc(RNPK, ['--homedir', RNPDIR2, '--password', PASSWORD, '--edit-key', 'dsa4096', '--add-subkey'], 'y\n')
        self.assertEqual(ret, 0)
        self.assertRegex(out, r'(?s)^.*ssb.*3072/RSA.*EXPIRES.*')

    def test_verify_enconly_key(self):
        ret, _, err = run_proc(RNP, ['--keyfile', data_path('test_messages/key-rsas-rsae.asc'), '--verify', data_path('test_messages/message-signed-rsae.txt.pgp')])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, r'(?s)^.*key is not usable for verification.*')
        self.assertNotRegex(err, r'(?s)^.*Good signature.*')
        self.assertRegex(err, r'(?s)^.*BAD signature.*Signature verification failure: 1 invalid signature')


class Encrypt(unittest.TestCase, TestIdMixin, KeyLocationChooserMixin):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        KeyLocationChooserMixin.__init__(self)

    def _encrypt_decrypt(self, e1, e2, failenc=False, faildec=False):
        keyfile, src, enc_out, dec_out = reg_workfiles(self.test_id, '.gpg',
                                                       '.in', '.enc', '.dec')
        random_text(src, 0x1337)

        if not self.operation_key_location and not self.operation_key_gencmd:
            raise RuntimeError("key not found")

        if self.operation_key_location:
            check_entity_result(e1.import_key(self.operation_key_location[0]), True, e1,
                                'key import')
            check_entity_result(e1.import_key(self.operation_key_location[1], True), True, e1,
                                'secret key import')
        else:
            check_entity_result(e1.generate_key_batch(self.operation_key_gencmd), True, e1,
                                'key generation')

        check_entity_result(e1.export_key(keyfile, False), True, e1, 'key export')
        check_entity_result(e2.import_key(keyfile), True, e2, 'key import')
        check_entity_result(e2.encrypt(e1.userid, enc_out, src), not failenc, e2, 'encryption')
        check_entity_result(e1.decrypt(dec_out, enc_out), not faildec, e1, 'decryption')
        clear_workfiles()

    def setUp(self):
        KeyLocationChooserMixin.__init__(self)
        self.rnp = Rnp(RNPDIR, RNP, RNPK)
        self.gpg = GnuPG(GPGHOME, GPG)
        self.rnp.password = self.gpg.password = PASSWORD
        self.rnp.userid = self.gpg.userid = self.test_id + AT_EXAMPLE

    @classmethod
    def tearDownClass(cls):
        clear_keyrings()


class EncryptElgamal(Encrypt):

    GPG_GENERATE_DSA_ELGAMAL_PATTERN = """
        Key-Type: dsa
        Key-Length: {0}
        Key-Usage: sign
        Subkey-Type: ELG-E
        Subkey-Length: {1}
        Subkey-Usage: encrypt
        Name-Real: Test Testovich
        Expire-Date: 1y
        Preferences: aes256 sha256 sha384 sha512 sha1 zlib
        Name-Email: {2}
        """

    RNP_GENERATE_DSA_ELGAMAL_PATTERN = "16\n{0}\n{0}\n"

    @property
    def elg_peer(self):
        if GPG_ELG:
            return self.gpg
        else:
            return self.rnp

    @staticmethod
    def key_pfx(sign_key_size, enc_key_size):
        return "GnuPG_dsa_elgamal_%d_%d" % (sign_key_size, enc_key_size)

    def do_test_encrypt(self, sign_key_size, enc_key_size):
        pfx = EncryptElgamal.key_pfx(sign_key_size, enc_key_size)
        self.operation_key_location = tuple((key_path(pfx, False), key_path(pfx, True)))
        self.rnp.userid = self.gpg.userid = pfx + AT_EXAMPLE
        # DSA 1024 key uses SHA-1 as hash but verification would succeed till 2024
        if sign_key_size == 1024:
            return
        self._encrypt_decrypt(self.elg_peer, self.rnp)

    def do_test_decrypt(self, sign_key_size, enc_key_size):
        pfx = EncryptElgamal.key_pfx(sign_key_size, enc_key_size)
        self.operation_key_location = tuple((key_path(pfx, False), key_path(pfx, True)))
        self.rnp.userid = self.gpg.userid = pfx + AT_EXAMPLE
        if sign_key_size == 1024:
            return
        self._encrypt_decrypt(self.rnp, self.elg_peer)

    def test_encrypt_P1024_1024(self): self.do_test_encrypt(1024, 1024)
    def test_encrypt_P1024_2048(self): self.do_test_encrypt(1024, 2048)
    def test_encrypt_P2048_2048(self): self.do_test_encrypt(2048, 2048)
    def test_encrypt_P3072_3072(self): self.do_test_encrypt(3072, 3072)
    def test_decrypt_P1024_1024(self): self.do_test_decrypt(1024, 1024)
    def test_decrypt_P2048_2048(self): self.do_test_decrypt(2048, 2048)
    def test_decrypt_P1234_1234(self): self.do_test_decrypt(1234, 1234)

    # 1024-bit key generation test was removed since it uses SHA1, which is not allowed for key signatures since Jan 19, 2024.

    def test_generate_elgamal_key1536_in_gpg_and_encrypt(self):
        if not GPG_ELG:
            self.skipTest("gpg does not support El Gamal")
        cmd = EncryptElgamal.GPG_GENERATE_DSA_ELGAMAL_PATTERN.format(1536, 1536, self.gpg.userid)
        self.operation_key_gencmd = cmd
        self._encrypt_decrypt(self.gpg, self.rnp)

    def test_generate_elgamal_key1024_in_rnp_and_decrypt(self):
        cmd = EncryptElgamal.RNP_GENERATE_DSA_ELGAMAL_PATTERN.format(1024)
        self.operation_key_gencmd = cmd
        self._encrypt_decrypt(self.rnp, self.elg_peer)


class EncryptEcdh(Encrypt):

    GPG_GENERATE_ECDH_ECDSA_PATTERN = """
        Key-Type: ecdsa
        Key-Curve: {0}
        Key-Usage: sign auth
        Subkey-Type: ecdh
        Subkey-Usage: encrypt
        Subkey-Curve: {0}
        Name-Real: Test Testovich
        Expire-Date: 1y
        Preferences: aes256 sha256 sha384 sha512 sha1 zlib
        Name-Email: {1}"""

    RNP_GENERATE_ECDH_ECDSA_PATTERN = "19\n{0}\n"

    def test_encrypt_nistP256(self):
        self.operation_key_gencmd = EncryptEcdh.GPG_GENERATE_ECDH_ECDSA_PATTERN.format(
            "nistp256", self.rnp.userid)
        self._encrypt_decrypt(self.gpg, self.rnp)

    def test_encrypt_nistP384(self):
        self.operation_key_gencmd = EncryptEcdh.GPG_GENERATE_ECDH_ECDSA_PATTERN.format(
            "nistp384", self.rnp.userid)
        self._encrypt_decrypt(self.gpg, self.rnp)

    def test_encrypt_nistP521(self):
        self.operation_key_gencmd = EncryptEcdh.GPG_GENERATE_ECDH_ECDSA_PATTERN.format(
            "nistp521", self.rnp.userid)
        self._encrypt_decrypt(self.gpg, self.rnp)

    def test_decrypt_nistP256(self):
        self.operation_key_gencmd = EncryptEcdh.RNP_GENERATE_ECDH_ECDSA_PATTERN.format(1)
        self._encrypt_decrypt(self.rnp, self.gpg)

    def test_decrypt_nistP384(self):
        self.operation_key_gencmd = EncryptEcdh.RNP_GENERATE_ECDH_ECDSA_PATTERN.format(2)
        self._encrypt_decrypt(self.rnp, self.gpg)

    def test_decrypt_nistP521(self):
        self.operation_key_gencmd = EncryptEcdh.RNP_GENERATE_ECDH_ECDSA_PATTERN.format(3)
        self._encrypt_decrypt(self.rnp, self.gpg)


class Sign(unittest.TestCase, TestIdMixin, KeyLocationChooserMixin):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        KeyLocationChooserMixin.__init__(self)

    SIZES = [20, 1000, 5000, 20000, 150000, 1000000]

    def _sign_verify(self, e1, e2, failsign=False, failver=False):
        '''
        Helper function for Sign verification
        1. e1 creates/loads key
        2. e1 exports key
        3. e2 imports key
        2. e1 signs message
        3. e2 verifies message

        eX == entityX
        '''
        keyfile, src, output = reg_workfiles(self.test_id, '.gpg', '.in', '.out')
        random_text(src, 0x1337)

        if not self.operation_key_location and not self.operation_key_gencmd:
            print(self.operation_key_gencmd)
            raise RuntimeError("key not found")

        if self.operation_key_location:
            check_entity_result(e1.import_key(self.operation_key_location[0]), True, e1,
                                'key import')
            check_entity_result(e1.import_key(self.operation_key_location[1], True), True, e1,
                                'secret key import')
        else:
            check_entity_result(e1.generate_key_batch(self.operation_key_gencmd), True, e1,
                                'key generation')
        check_entity_result(e1.export_key(keyfile, False), True, e1, 'key export')
        check_entity_result(e2.import_key(keyfile), True, e2, 'key import')
        check_entity_result(e1.sign(output, src), not failsign, e1, 'signing')
        check_entity_result(e2.verify(output), not failver, e2, 'verification')
        clear_workfiles()

    def setUp(self):
        KeyLocationChooserMixin.__init__(self)
        self.rnp = Rnp(RNPDIR, RNP, RNPK)
        self.gpg = GnuPG(GPGHOME, GPG)
        self.rnp.password = self.gpg.password = PASSWORD
        self.rnp.userid = self.gpg.userid = self.test_id + AT_EXAMPLE

    @classmethod
    def tearDownClass(cls):
        clear_keyrings()


class SignECDSA(Sign):
    # {0} must be replaced by ID of the curve 3,4 or 5 (NIST-256,384,521)
    # CURVES = ["NIST P-256", "NIST P-384", "NIST P-521"]
    GPG_GENERATE_ECDSA_PATTERN = """
        Key-Type: ecdsa
        Key-Curve: {0}
        Key-Usage: sign auth
        Name-Real: Test Testovich
        Expire-Date: 1y
        Preferences: twofish sha512 zlib
        Name-Email: {1}"""

    # {0} must be replaced by ID of the curve 1,2 or 3 (NIST-256,384,521)
    RNP_GENERATE_ECDSA_PATTERN = "19\n{0}\n"

    def test_sign_P256(self):
        cmd = SignECDSA.RNP_GENERATE_ECDSA_PATTERN.format(1)
        self.operation_key_gencmd = cmd
        self._sign_verify(self.rnp, self.gpg)

    def test_sign_P384(self):
        cmd = SignECDSA.RNP_GENERATE_ECDSA_PATTERN.format(2)
        self.operation_key_gencmd = cmd
        self._sign_verify(self.rnp, self.gpg)

    def test_sign_P521(self):
        cmd = SignECDSA.RNP_GENERATE_ECDSA_PATTERN.format(3)
        self.operation_key_gencmd = cmd
        self._sign_verify(self.rnp, self.gpg)

    def test_verify_P256(self):
        cmd = SignECDSA.GPG_GENERATE_ECDSA_PATTERN.format("nistp256", self.rnp.userid)
        self.operation_key_gencmd = cmd
        self._sign_verify(self.gpg, self.rnp)

    def test_verify_P384(self):
        cmd = SignECDSA.GPG_GENERATE_ECDSA_PATTERN.format("nistp384", self.rnp.userid)
        self.operation_key_gencmd = cmd
        self._sign_verify(self.gpg, self.rnp)

    def test_verify_P521(self):
        cmd = SignECDSA.GPG_GENERATE_ECDSA_PATTERN.format("nistp521", self.rnp.userid)
        self.operation_key_gencmd = cmd
        self._sign_verify(self.gpg, self.rnp)

    def test_hash_truncation(self):
        '''
        Signs message hashed with SHA512 with a key of size 256. Implementation
        truncates leftmost 256 bits of a hash before signing (see FIPS 186-4, 6.4)
        '''
        cmd = SignECDSA.RNP_GENERATE_ECDSA_PATTERN.format(1)
        rnp = self.rnp.copy()
        rnp.hash = 'SHA512'
        self.operation_key_gencmd = cmd
        self._sign_verify(rnp, self.gpg)


class SignDSA(Sign):
    # {0} must be replaced by ID of the curve 3,4 or 5 (NIST-256,384,521)
    # CURVES = ["NIST P-256", "NIST P-384", "NIST P-521"]
    GPG_GENERATE_DSA_PATTERN = """
        Key-Type: dsa
        Key-Length: {0}
        Key-Usage: sign auth
        Name-Real: Test Testovich
        Expire-Date: 1y
        Preferences: twofish sha256 sha384 sha512 sha1 zlib
        Name-Email: {1}"""

    # {0} must be replaced by ID of the curve 1,2 or 3 (NIST-256,384,521)
    RNP_GENERATE_DSA_PATTERN = "17\n{0}\n{0}\n"

    @staticmethod
    def key_pfx(p): return "GnuPG_dsa_elgamal_%d_%d" % (p, p)

    def do_test_sign(self, p_size):
        pfx = SignDSA.key_pfx(p_size)
        self.operation_key_location = tuple((key_path(pfx, False), key_path(pfx, True)))
        self.rnp.userid = self.gpg.userid = pfx + AT_EXAMPLE
        # DSA 1024-bit key uses SHA-1 so verification would not fail till 2024
        self._sign_verify(self.rnp, self.gpg)

    def do_test_verify(self, p_size):
        pfx = SignDSA.key_pfx(p_size)
        self.operation_key_location = tuple((key_path(pfx, False), key_path(pfx, True)))
        self.rnp.userid = self.gpg.userid = pfx + AT_EXAMPLE
        # DSA 1024-bit key uses SHA-1, but verification would fail since SHA1 is used by GnuPG
        self._sign_verify(self.gpg, self.rnp, False, p_size <= 1024)

    def test_sign_P1024_Q160(self): self.do_test_sign(1024)
    def test_sign_P2048_Q256(self): self.do_test_sign(2048)
    def test_sign_P3072_Q256(self): self.do_test_sign(3072)
    def test_sign_P2112_Q256(self): self.do_test_sign(2112)

    def test_verify_P1024_Q160(self): self.do_test_verify(1024)
    def test_verify_P2048_Q256(self): self.do_test_verify(2048)
    def test_verify_P3072_Q256(self): self.do_test_verify(3072)
    def test_verify_P2112_Q256(self): self.do_test_verify(2112)

    def test_sign_P1088_Q224(self):
        self.operation_key_gencmd = SignDSA.RNP_GENERATE_DSA_PATTERN.format(1088)
        self._sign_verify(self.rnp, self.gpg)

    def test_verify_P1088_Q224(self):
        self.operation_key_gencmd = SignDSA.GPG_GENERATE_DSA_PATTERN.format("1088", self.rnp.userid)
        self._sign_verify(self.gpg, self.rnp)

    def test_hash_truncation(self):
        '''
        Signs message hashed with SHA512 with a key of size 160 bits. Implementation
        truncates leftmost 160 bits of a hash before signing (see FIPS 186-4, 4.2)
        '''
        rnp = self.rnp.copy()
        rnp.hash = 'SHA512'
        self.operation_key_gencmd = SignDSA.RNP_GENERATE_DSA_PATTERN.format(1024)
        self._sign_verify(rnp, self.gpg)


class EncryptSignRSA(Encrypt, Sign):

    GPG_GENERATE_RSA_PATTERN = """
        Key-Type: rsa
        Key-Length: {0}
        Key-Usage: sign auth
        Subkey-Type: rsa
        Subkey-Length: {0}
        Subkey-Usage: encrypt
        Name-Real: Test Testovich
        Expire-Date: 1y
        Preferences: twofish sha256 sha384 sha512 sha1 zlib
        Name-Email: {1}"""

    RNP_GENERATE_RSA_PATTERN = "1\n{0}\n"

    @staticmethod
    def key_pfx(p): return "GnuPG_rsa_%d_%d" % (p, p)

    def do_encrypt_verify(self, key_size):
        pfx = EncryptSignRSA.key_pfx(key_size)
        self.operation_key_location = tuple((key_path(pfx, False), key_path(pfx, True)))
        self.rnp.userid = self.gpg.userid = pfx + AT_EXAMPLE
        self._encrypt_decrypt(self.gpg, self.rnp)
        self._sign_verify(self.gpg, self.rnp)

    def do_rnp_decrypt_sign(self, key_size):
        pfx = EncryptSignRSA.key_pfx(key_size)
        self.operation_key_location = tuple((key_path(pfx, False), key_path(pfx, True)))
        self.rnp.userid = self.gpg.userid = pfx + AT_EXAMPLE
        self._encrypt_decrypt(self.rnp, self.gpg)
        self._sign_verify(self.rnp, self.gpg)

    def test_rnp_encrypt_verify_2048(self): self.do_encrypt_verify(2048)
    def test_rnp_encrypt_verify_3072(self): self.do_encrypt_verify(3072)
    def test_rnp_encrypt_verify_4096(self): self.do_encrypt_verify(4096)

    def test_rnp_decrypt_sign_2048(self): self.do_rnp_decrypt_sign(2048)
    def test_rnp_decrypt_sign_3072(self): self.do_rnp_decrypt_sign(3072)
    def test_rnp_decrypt_sign_4096(self): self.do_rnp_decrypt_sign(4096)

    def setUp(self):
        Encrypt.setUp(self)

    @classmethod
    def tearDownClass(cls):
        Encrypt.tearDownClass()


class PkeskV6(unittest.TestCase):
    '''RFC 9580 PKESK v6 + SEIPD v2 to a v4 ECDH Curve25519Legacy subkey.

    Messages are from Delta Chat / rpgp (anonymous recipient) and sq (recipient
    fingerprint). See https://github.com/rnpgp/rnp/issues/1770.
    '''

    def test_ecdh_legacy_interop(self):
        if not RNP_CRYPTO_REFRESH or not RNP_AEAD_OCB:
            self.skipTest('crypto refresh with OCB is required')
        base = 'test_messages/pkeskv6-ecdh'
        seckey = data_path(base + '/seckey.asc')
        v1 = data_path(base + '/seipdv1-anon.asc')
        v2 = data_path(base + '/seipdv2-anon.asc')
        v2_fp = data_path(base + '/seipdv2-fp.asc')
        dec = os.path.join(WORKDIR, 'pkeskv6.dec')
        plain = 'hello from deltachat core'
        hidden_ignored = r'(?s)^.*Warning: message has hidden recipient, but it was ignored\..*'
        hidden_try = r'(?s)^.*This message has hidden recipient\. Will attempt to use all secret keys.*'
        good_sig = r'(?s)^.*Signature\(s\) verified successfully.*'

        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '-d', v2_fp, '--output', dec])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'hidden recipient')
        self.assertEqual(file_text(dec), 'hello v2 visible\n')
        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '-v', v2_fp])
        self.assertEqual(ret, 0)
        self.assertNotRegex(err, r'Signature verification failure')
        remove_files(dec)

        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '-d', v2, '--output', dec])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, hidden_ignored)
        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-d', v2, '--output', dec])
        self.assertEqual(ret, 0)
        self.assertRegex(err, hidden_try)
        self.assertRegex(err, good_sig)
        self.assertEqual(file_text(dec), plain)
        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-v', v2])
        self.assertEqual(ret, 0)
        self.assertRegex(err, good_sig)
        remove_files(dec)

        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '-d', v1, '--output', dec])
        self.assertNotEqual(ret, 0)
        self.assertRegex(err, hidden_ignored)
        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-d', v1, '--output', dec])
        self.assertEqual(ret, 0)
        self.assertRegex(err, hidden_try)
        self.assertRegex(err, good_sig)
        self.assertEqual(file_text(dec), plain)
        ret, _, err = run_proc(RNP, ['--keyfile', seckey, '--notty', '--allow-hidden', '-v', v1])
        self.assertEqual(ret, 0)
        self.assertRegex(err, good_sig)
        remove_files(dec)


def rnp_pk_alg_names():
    ret, out, _ = run_proc(RNP, ['--version'])
    if ret != 0:
        return []
    for line in out.splitlines():
        if line.startswith('Public key:'):
            return [alg.strip() for alg in line.split(':', 1)[1].split(',')]
    return []


class RnpSop(unittest.TestCase):
    '''Tests for the rnpsop tool, implementing the Stateless OpenPGP Command Line
    interface subset (draft-dkg-openpgp-stateless-cli).
    '''

    UID1 = 'sopv-alice@rnp'
    UID2 = 'sopv-bob@rnp'

    # VERIFICATIONS line: ISO-8601 UTC stamp, component key fingerprint,
    # primary key fingerprint, signature mode and the signers JSON object.
    RE_VERIFICATIONS = re.compile(
        r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) ' +
        r'([0-9A-F]{40,64}) ([0-9A-F]{40,64}) ' +
        r'mode:(binary|text) ' +
        r'(\{"signers": \[[^\]]*\]\})$')

    @classmethod
    def setUpClass(cls):
        rnp_genkey_rsa(cls.UID1)
        rnp_genkey_rsa(cls.UID2)

    def tearDown(self):
        clear_workfiles()

    @classmethod
    def export_cert(cls, uid, secret=False):
        params = ['--homedir', RNPDIR, '--secret'] if secret else ['--homedir', RNPDIR]
        params += ['--export-key', uid]
        ret, out, err = run_proc(RNPK, params)
        if ret != 0:
            raise_err('key export failed', err)
        return out

    @classmethod
    def write_keyfile(cls, mainname, uid, secret=False):
        path = os.path.join(WORKDIR, mainname)
        with open(path, 'w+') as f:
            f.write(cls.export_cert(uid, secret))
        return path

    @classmethod
    def sign_file(cls, src, dst, uid, detached=False, cleartext=False, armor=False):
        pipe = pswd_pipe(PASSWORD)
        params = ['--homedir', RNPDIR, '--pass-fd', str(pipe)]
        params += ['--clearsign'] if cleartext else ['--sign']
        if detached:
            params += ['--detach']
        params += ['--userid', escape_regex(uid)]
        params += [src, '--output', dst]
        if armor:
            params += ['--armor']
        ret, _, err = run_proc(RNP, params)
        os.close(pipe)
        if ret != 0:
            raise_err('rnp signing failed', err)
        return dst

    def sop_run(self, params, stdin_data=None, extra_env=None):
        '''Run rnpsop with byte-safe input/output handling.
        Returns (exitcode, stdout_text, stderr_text).'''
        import subprocess
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        if isinstance(stdin_data, str):
            stdin_data = stdin_data.encode(CONSOLE_ENCODING)
        proc = subprocess.run([RNPSOP] + params,
                              input=stdin_data if stdin_data is not None else b'',
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,
                              env=env)
        return (proc.returncode,
                proc.stdout.decode(CONSOLE_ENCODING),
                proc.stderr.decode(CONSOLE_ENCODING))

    def sop_run_bytes(self, params, stdin_data=None, extra_env=None):
        '''Run rnpsop and return raw stdout bytes.'''
        import subprocess
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        if isinstance(stdin_data, str):
            stdin_data = stdin_data.encode(CONSOLE_ENCODING)
        proc = subprocess.run([RNPSOP] + params,
                              input=stdin_data if stdin_data is not None else b'',
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,
                              env=env)
        return proc.returncode, proc.stdout, proc.stderr.decode(CONSOLE_ENCODING)

    def sop_verify_lines(self, output):
        lines = [line for line in output.split('\n') if line]
        for line in lines:
            self.assertRegex(line, self.RE_VERIFICATIONS)
        return lines

    def test_version(self):
        ret, out, err = self.sop_run(['version'])
        self.assertEqual(ret, 0)
        self.assertEqual(err, '')
        plain = out.strip()
        self.assertRegex(plain, r'^RNP \S+$')
        ret, out, err = self.sop_run(['version', '--extended'])
        self.assertEqual(ret, 0)
        self.assertEqual(out.split('\n')[0].strip(), plain)
        self.assertGreater(len(out.strip().split('\n')), 1)
        ret, out, err = self.sop_run(['version', '--backend'])
        self.assertEqual(ret, 0)
        self.assertRegex(out.strip(), r'^\S+ \S+$')
        ret, out, err = self.sop_run(['version', '--sopv'])
        self.assertEqual(ret, 0)
        self.assertEqual(out.strip(), '1.2')
        ret, out, err = self.sop_run(['version', '--sop-spec'])
        self.assertEqual(ret, 0)
        self.assertEqual(out.strip(), 'draft-dkg-openpgp-stateless-cli-17')
        # mutually exclusive options
        ret, _, _ = self.sop_run(['version', '--extended', '--backend'])
        self.assertEqual(ret, 83)
        # unsupported option
        ret, _, _ = self.sop_run(['version', '--bogus'])
        self.assertEqual(ret, 37)
        # no subcommand / unknown subcommand
        ret, _, err = self.sop_run([])
        self.assertEqual(ret, 19)
        self.assertIn('indirect outputs may use the @FD:NUMBER designator', err)
        ret, _, _ = self.sop_run(['nosuchsubcommand'])
        self.assertEqual(ret, 69)
        ret, _, _ = self.sop_run(['extract-certificates'])
        self.assertEqual(ret, 69)
        # --debug is universal and may precede the subcommand
        ret, out, err = self.sop_run(['--debug', 'version'])
        self.assertEqual(ret, 0, err)
        self.assertEqual(out.split('\n')[0].strip(), plain)
        ret, out, err = self.sop_run(['--debug', 'version', '--sop-spec'])
        self.assertEqual(ret, 0, err)
        self.assertEqual(out.strip(), 'draft-dkg-openpgp-stateless-cli-17')
        ret, out, err = self.sop_run(['--debug', '--debug', 'version', '--sopv'])
        self.assertEqual(ret, 0, err)
        self.assertEqual(out.strip(), '1.2')

    def test_list_profiles(self):
        for sub in ['verify', 'inline-verify', 'validate-userid', 'armor', 'dearmor',
                    'inline-detach', 'sign', 'inline-sign', 'revoke-key', 'certify-userid',
                    'merge-certs', 'change-key-password']:
            ret, _, err = self.sop_run(['list-profiles', sub])
            self.assertEqual(ret, 89)
        ret, out, err = self.sop_run(['list-profiles', 'generate-key'])
        self.assertEqual(ret, 0, err)
        self.assertTrue(out.startswith('rfc4880:'))
        self.assertIn('aliases: default, compatibility', out)
        self.assertNotIn('default:', out)
        pk_algs = rnp_pk_alg_names()
        have9580 = (RNP_CRYPTO_REFRESH and ('ED448' in pk_algs) and ('X448' in pk_algs))
        have9980 = (have9580 and RNP_PQC and ('ML-DSA-65+ED25519' in pk_algs) and
                    ('ML-KEM-768+X25519' in pk_algs))
        if have9580:
            self.assertIn('rfc9580:', out)
        else:
            self.assertNotIn('rfc9580:', out)
        if have9980:
            self.assertIn('rfc9980:', out)
        else:
            self.assertNotIn('rfc9980:', out)
        have_compat = (RNP_CRYPTO_REFRESH and RNP_PQC and
                       ('ML-KEM-768+X25519' in pk_algs))
        if have_compat:
            self.assertIn('draft-dkg-openpgp-compat-2026-02:', out)
        else:
            self.assertNotIn('draft-dkg-openpgp-compat-2026-02:', out)
        ret, out, err = self.sop_run(['list-profiles', 'encrypt'])
        self.assertEqual(ret, 0, err)
        self.assertTrue(out.startswith('default:'))
        # draft section 7.12: no more than four profiles may be listed
        encrypt_lines = out.strip().splitlines()
        self.assertEqual(len(encrypt_lines), 4)
        self.assertTrue(encrypt_lines[1].startswith('rfc4880:'))
        self.assertTrue(encrypt_lines[2].startswith('rfc9580:'))
        self.assertTrue(encrypt_lines[3].startswith('rfc9980:'))
        for alias in ['compatibility', 'performance', 'security', 'rfc4880', 'rfc9580',
                      'rfc9980', 'librepgp']:
            self.assertIn(alias, out)
        self.assertNotIn('librepgp:', out)
        # --debug works before or after the list-profiles subcommand
        for extra in [['list-profiles', 'encrypt', '--debug'],
                      ['--debug', 'list-profiles', 'encrypt'],
                      ['list-profiles', '--debug', 'encrypt', '--debug']]:
            ret, dbg_out, err = self.sop_run(extra)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dbg_out, out)
        ret, out, err = self.sop_run(['list-profiles', 'update-key'])
        self.assertEqual(ret, 0, err)
        self.assertTrue(out.startswith('default:'))
        self.assertIn('weak self-signature hashes', out)
        self.assertEqual(len(out.strip().splitlines()), 1)
        ret, _, err = self.sop_run(['list-profiles'])
        self.assertEqual(ret, 19)
        ret, _, err = self.sop_run(['list-profiles', 'nosuchsubcommand'])
        self.assertEqual(ret, 69)

    def test_armor_dearmor(self):
        src, sig, cert = reg_workfiles('armor', '.txt', '.sig', '.cert')
        random_text(src, 100)
        with open(cert, 'w+') as f:
            f.write(self.export_cert(self.UID1))
        cert_armored = read_file_bytes(cert)
        # dearmor armored certificate
        ret, cert_bin, err = self.sop_run_bytes(['dearmor'], cert_armored)
        self.assertEqual(ret, 0, err)
        self.assertGreater(len(cert_bin), 0)
        self.assertNotIn(b'-----BEGIN PGP', cert_bin)
        # armor the binary form back
        ret, armored, err = self.sop_run_bytes(['armor'], cert_bin)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PUBLIC KEY BLOCK-----', armored)
        # idempotent on already-armored input
        ret, armored2, err = self.sop_run_bytes(['armor'], armored)
        self.assertEqual(ret, 0, err)
        self.assertEqual(armored2, armored)
        # idempotent on binary input
        ret, same, err = self.sop_run_bytes(['dearmor'], cert_bin)
        self.assertEqual(ret, 0, err)
        self.assertEqual(same, cert_bin)
        # detached signature round trip
        self.sign_file(src, sig, self.UID1, detached=True)
        sig_bin = read_file_bytes(sig)
        ret, sig_arm, err = self.sop_run_bytes(['armor'], sig_bin)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP SIGNATURE-----', sig_arm)
        ret, sig_bin2, err = self.sop_run_bytes(['dearmor'], sig_arm)
        self.assertEqual(ret, 0, err)
        self.assertEqual(sig_bin2, sig_bin)
        # invalid data
        ret, _, err = self.sop_run_bytes(['armor'], b'not openpgp data')
        self.assertEqual(ret, 41)
        ret, _, err = self.sop_run_bytes(['dearmor'], b'not openpgp data')
        self.assertEqual(ret, 41)
        bad = (b'-----BEGIN PGP MESSAGE-----\n\nnotbase64!!!\n'
               b'-----END PGP MESSAGE-----\n')
        ret, _, err = self.sop_run_bytes(['dearmor'], bad)
        self.assertEqual(ret, 41)

    def test_inline_detach(self):
        src, msg_arm, msg_bin, msg_csf, cert, out_a, out_b, out_c, out_bin, missing = \
            reg_workfiles('detach', '.txt', '.asc', '.bin', '.csf', '.cert', '.sig',
                          '.sig.bin', '.sig.csf', '.noarmor.sig', '.missing')
        content = 'This is the inline-signed message.\nLine two.\n'
        with open(src, 'w+') as f:
            f.write(content)
        with open(cert, 'w+') as f:
            f.write(self.export_cert(self.UID1))
        self.sign_file(src, msg_arm, self.UID1, armor=True)
        self.sign_file(src, msg_bin, self.UID1)
        self.sign_file(src, msg_csf, self.UID1, cleartext=True)
        for signed, out_path in [(msg_arm, out_a), (msg_bin, out_b),
                                 (msg_csf, out_c)]:
            data = read_file_bytes(signed)
            ret, payload, err = self.sop_run_bytes(
                ['inline-detach', '--signatures-out=' + out_path], data)
            self.assertEqual(ret, 0, err)
            self.assertEqual(payload.replace(b'\r\n', b'\n'), content.encode())
            self.assertTrue(os.path.isfile(out_path))
            ret, out, err = self.sop_run(['verify', out_path, cert], payload)
            self.assertEqual(ret, 0, err)
            lines = self.sop_verify_lines(out)
            self.assertEqual(len(lines), 1)
        # --no-armor outputs a binary detached signature
        data = read_file_bytes(msg_arm)
        ret, payload, err = self.sop_run_bytes(
            ['inline-detach', '--no-armor', '--signatures-out=' + out_bin], data)
        self.assertEqual(ret, 0, err)
        self.assertEqual(payload.replace(b'\r\n', b'\n'), content.encode())
        self.assertNotIn(b'-----BEGIN PGP', read_file_bytes(out_bin))
        ret, out, err = self.sop_run(['verify', out_bin, cert], payload)
        self.assertEqual(ret, 0, err)
        # existing output file must fail
        ret, _, err = self.sop_run_bytes(
            ['inline-detach', '--signatures-out=' + out_a], data)
        self.assertEqual(ret, 59)
        # missing --signatures-out
        ret, _, err = self.sop_run_bytes(['inline-detach'], data)
        self.assertEqual(ret, 19)
        # input that is not inline-signed
        ret, _, err = self.sop_run_bytes(
            ['inline-detach', '--signatures-out=' + missing], content.encode())
        self.assertEqual(ret, 41)
        self.assertFalse(os.path.exists(missing))

    def test_sign(self):
        cert1 = self.write_keyfile('sctl.cert1', self.UID1)
        cert2 = self.write_keyfile('sctl.cert2', self.UID2)
        tsk1 = self.write_keyfile('sctl.tsk1', self.UID1, secret=True)
        tsk2 = self.write_keyfile('sctl.tsk2', self.UID2, secret=True)
        sig, sig_text, sig_bin, sig_multi, micalg, micalg2, pw, badpw = reg_workfiles(
            'sign', '.sig', '.tsig', '.binsig', '.multi.sig', '.micalg', '.micalg2',
            '.pw', '.badpw')
        write_fixture_file(pw)
        with open(badpw, 'w+') as f:
            f.write('not-the-password\n')
        content = 'We all ♥ OpenPGP!\nline two\n'
        data = content.encode()
        # missing password
        ret, out, err = self.sop_run_bytes(['sign', tsk1], data)
        self.assertEqual(ret, 67)
        # wrong password
        ret, out, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + badpw, tsk1], data)
        self.assertEqual(ret, 67)
        # correct password (file ends with a newline)
        ret, out, err = self.sop_run_bytes(['sign', '--with-key-password=' + pw, tsk1], data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP SIGNATURE-----', out)
        with open(sig, 'wb') as f:
            f.write(out)
        ret, vout, verr = self.sop_run(['verify', sig, cert1], data)
        self.assertEqual(ret, 0, verr)
        lines = self.sop_verify_lines(vout)
        self.assertEqual(len(lines), 1)
        self.assertIn('mode:binary', lines[0])
        # text-mode signature
        ret, out, err = self.sop_run_bytes(
            ['sign', '--as=text', '--with-key-password=' + pw, tsk1], data)
        self.assertEqual(ret, 0, err)
        with open(sig_text, 'wb') as f:
            f.write(out)
        ret, vout, verr = self.sop_run(['verify', sig_text, cert1], data)
        self.assertEqual(ret, 0, verr)
        lines = self.sop_verify_lines(vout)
        self.assertIn('mode:text', lines[0])
        # repeated CRs before LF and a trailing CR at EOF are content (#2771)
        msg_crcr = b'a\r\r\na'
        msg_cr = b'a\r\na'
        sig_crcr = reg_workfiles('sign', '.crcr.sig')[0]
        ret, out, err = self.sop_run_bytes(
            ['sign', '--as=text', '--with-key-password=' + pw, tsk1], msg_crcr)
        self.assertEqual(ret, 0, err)
        with open(sig_crcr, 'wb') as f:
            f.write(out)
        ret, _, verr = self.sop_run(['verify', sig_crcr, cert1], msg_crcr)
        self.assertEqual(ret, 0, verr)
        ret, _, verr = self.sop_run(['verify', sig_crcr, cert1], msg_cr)
        self.assertEqual(ret, 3)
        self.assertIn('No valid signatures found', verr)
        sig_endcr = reg_workfiles('sign', '.endcr.sig')[0]
        ret, out, err = self.sop_run_bytes(
            ['sign', '--as=text', '--with-key-password=' + pw, tsk1], b'abc\r')
        self.assertEqual(ret, 0, err)
        with open(sig_endcr, 'wb') as f:
            f.write(out)
        ret, _, verr = self.sop_run(['verify', sig_endcr, cert1], b'abc\r')
        self.assertEqual(ret, 0, verr)
        ret, _, verr = self.sop_run(['verify', sig_endcr, cert1], b'abc')
        self.assertEqual(ret, 3, verr)
        # binary (unarmored) signature
        ret, out, err = self.sop_run_bytes(
            ['sign', '--no-armor', '--with-key-password=' + pw, tsk1], data)
        self.assertEqual(ret, 0, err)
        self.assertNotIn(b'-----BEGIN PGP', out)
        with open(sig_bin, 'wb') as f:
            f.write(out)
        ret, _, verr = self.sop_run(['verify', sig_bin, cert1], data)
        self.assertEqual(ret, 0, verr)
        # multiple signing keys -> one signature each
        ret, out, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, tsk1, tsk2], data)
        self.assertEqual(ret, 0, err)
        with open(sig_multi, 'wb') as f:
            f.write(out)
        ret, vout, verr = self.sop_run(['verify', sig_multi, cert1, cert2], data)
        self.assertEqual(ret, 0, verr)
        self.assertEqual(len(self.sop_verify_lines(vout)), 2)
        # --micalg-out and canonical text requirement
        canon = b'hello\r\nworld\r\n'
        ret, out, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, '--micalg-out=' + micalg, tsk1], canon)
        self.assertEqual(ret, 0, err)
        self.assertEqual(file_text(micalg), 'pgp-sha256')
        ret, out, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, '--micalg-out=' + micalg2, tsk1],
            b'hello\nworld\n')
        self.assertEqual(ret, 53)
        ret, out, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, '--micalg-out=' + micalg, tsk1], canon)
        self.assertEqual(ret, 59)
        # error cases
        ret, _, err = self.sop_run_bytes(['sign', cert1], data)
        self.assertEqual(ret, 41)
        ret, _, err = self.sop_run_bytes(['sign'], data)
        self.assertEqual(ret, 19)
        ret, _, err = self.sop_run_bytes(['sign', '--bogus', tsk1], data)
        self.assertEqual(ret, 37)
        ret, _, err = self.sop_run_bytes(['sign', '--as=bogus', tsk1], data)
        self.assertEqual(ret, 41)

    def test_output_file_safety(self):
        '''Output files are created exclusively, never through a symbolic
        link, and secret outputs are created with 0600 permissions.'''
        cert = self.write_keyfile('outsafe.cert', self.UID1)
        tsk = self.write_keyfile('outsafe.tsk', self.UID1, secret=True)
        pw, sk = reg_workfiles('outsafe', '.pw', '.sk')
        write_fixture_file(pw)
        content = b'output file safety\n'
        # the session key output is created with 0600 permissions
        ret, enc, err = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, '--session-key-out=' + sk], content)
        self.assertEqual(ret, 0, err)
        if not is_windows():
            self.assertEqual(stat.S_IMODE(os.stat(sk).st_mode), 0o600)
        # an existing output file is refused
        ret, out, _ = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, '--session-key-out=' + sk], content)
        self.assertEqual(ret, 59)
        self.assertEqual(out, b'')
        if is_windows():
            return
        # a dangling symbolic link is refused and its target is not created
        target, link = reg_workfiles('outsafe', '.target', '.link')
        os.symlink(target, link)
        ret, out, _ = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, '--session-key-out=' + link], content)
        self.assertEqual(ret, 59)
        self.assertEqual(out, b'')
        self.assertFalse(os.path.exists(target))
        self.assertTrue(os.path.islink(link))
        # a symbolic link to an existing file is not followed
        victim, link2 = reg_workfiles('outsafe', '.victim', '.link2')
        with open(victim, 'wb') as f:
            f.write(b'keep me')
        os.symlink(victim, link2)
        ret, out, _ = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, '--session-key-out=' + link2], content)
        self.assertEqual(ret, 59)
        self.assertEqual(read_file_bytes(victim), b'keep me')
        # other rnpsop output files use the same exclusive creation
        mtarg, mlink = reg_workfiles('outsafe', '.micalg.target', '.micalg.link')
        os.symlink(mtarg, mlink)
        ret, out, _ = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, '--micalg-out=' + mlink, tsk],
            b'hello\r\nworld\r\n')
        self.assertEqual(ret, 59)
        self.assertFalse(os.path.exists(mtarg))

    def test_verifications_json_utf8(self):
        '''Invalid UTF-8 in --verify-with names is replaced by U+FFFD in the
        VERIFICATIONS JSON output.'''
        if is_windows() or sys.platform == 'darwin':
            self.skipTest('byte-range file names require a byte-oriented filesystem')
        import subprocess
        tsk = self.write_keyfile('utf8.tsk', self.UID1, secret=True)
        pw, sig = reg_workfiles('utf8verify', '.pw', '.sig')
        write_fixture_file(pw)
        data = b'utf8 json test\n'
        ret, sigbytes, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, tsk], data)
        self.assertEqual(ret, 0, err)
        with open(sig, 'wb') as f:
            f.write(sigbytes)
        ret, certbytes, err = self.sop_run_bytes(['extract-cert', tsk])
        self.assertEqual(ret, 0, err)
        badname = os.fsencode(WORKDIR) + b'/utf8-\xff.cert'
        fd = os.open(badname, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, certbytes)
        finally:
            os.close(fd)
        try:
            proc = subprocess.run([os.fsencode(RNPSOP), b'verify', os.fsencode(sig),
                                   badname],
                                  input=data, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode())
            out = proc.stdout.decode('utf-8')
            self.assertNotIn('\ufffd', out)
            self.assertIn('\\ufffd', out)
            doc = json.loads(out[out.index('{'):].strip())
            self.assertEqual(len(doc['signers']), 1)
            self.assertIn('\ufffd', doc['signers'][0])
        finally:
            os.unlink(badname)

    def test_receipt(self):
        cert = self.write_keyfile('soprcpt.cert', self.UID1)
        tsk = self.write_keyfile('soprcpt.tsk', self.UID1, secret=True)
        pw, rcpt, sigfile, vrcpt, vfrcpt, encrcpt, decrcpt = reg_workfiles(
            'soprcpt', '.pw', '.sign.json', '.sig', '.verify.json', '.fail.json',
            '.enc.json', '.dec.json')
        write_fixture_file(pw)
        content = 'sop receipt payload\n'
        data = content.encode()

        def sha(b):
            return hashlib.sha256(b).hexdigest()

        def check_receipt(path, op, mode):
            with open(path) as f:
                r = json.load(f)
            self.assertEqual(r['schema'], 'rnp-operation-receipt')
            self.assertEqual(r['schema_version'], 1)
            self.assertEqual(r['operation'], op)
            self.assertEqual(r['mode'], mode)
            for field in ('rnp_version', 'algorithm', 'hash', 'key_fingerprints',
                          'policy_profile', 'timestamps', 'input_sha256',
                          'input_size', 'output_sha256', 'output_size', 'status'):
                self.assertIn(field, r)
            self.assertTrue(os.path.isfile(path + '.sig'))
            ret, _, err = run_proc(RNP, ['--homedir', RNPDIR, '--verify', path + '.sig'])
            self.assertEqual(ret, 0, err)
            return r

        ret, sig, err = self.sop_run_bytes(
            ['sign', '--no-armor', '--with-key-password=' + pw,
             '--receipt=' + rcpt, tsk], data)
        self.assertEqual(ret, 0, err)
        with open(sigfile, 'wb') as f:
            f.write(sig)
        r = check_receipt(rcpt, 'sign', 'detached')
        self.assertEqual(r['input_sha256'], sha(data))
        self.assertEqual(r['output_sha256'], sha(sig))
        self.assertTrue(r['key_fingerprints'])

        ret, out, err = self.sop_run(
            ['verify', '--with-key-password=' + pw, '--receipt=' + vrcpt,
             '--receipt-key=' + tsk, sigfile, cert], data)
        self.assertEqual(ret, 0, err)
        r = check_receipt(vrcpt, 'verify', 'detached')
        self.assertEqual(r['input_sha256'], sha(sig))
        self.assertEqual(r['source_sha256'], sha(data))
        self.assertEqual(r['status'], 'success')

        ret, out, err = self.sop_run(
            ['verify', '--with-key-password=' + pw, '--receipt=' + vfrcpt,
             '--receipt-key=' + tsk, sigfile, cert], b'tampered')
        self.assertEqual(ret, 3)
        r = check_receipt(vfrcpt, 'verify', 'detached')
        self.assertEqual(r['status'], 'failure')
        self.assertTrue(r['failure_reason'])

        ret, ciphertext, err = self.sop_run_bytes(
            ['encrypt', '--no-armor', '--with-key-password=' + pw,
             '--receipt=' + encrcpt, '--receipt-key=' + tsk, cert], data)
        self.assertEqual(ret, 0, err)
        r = check_receipt(encrcpt, 'encrypt', 'binary')
        self.assertEqual(r['algorithm'], 'AES256')
        self.assertEqual(r['input_sha256'], sha(data))
        self.assertEqual(r['output_sha256'], sha(ciphertext))

        ret, plain, err = self.sop_run(
            ['decrypt', '--with-key-password=' + pw, '--receipt=' + decrcpt,
             '--receipt-key=' + tsk, tsk], ciphertext)
        self.assertEqual(ret, 0, err)
        self.assertEqual(plain, content)
        r = check_receipt(decrcpt, 'decrypt', 'inline')
        self.assertEqual(r['input_sha256'], sha(ciphertext))
        self.assertEqual(r['output_sha256'], sha(data))

    def test_inline_sign(self):
        cert1 = self.write_keyfile('isctl.cert1', self.UID1)
        tsk1 = self.write_keyfile('isctl.tsk1', self.UID1, secret=True)
        pw = reg_workfiles('isign', '.pw')[0]
        write_fixture_file(pw)
        content = 'This is the message.\nSecond line.\n'
        data = content.encode()
        for extra in [[], ['--as=binary'], ['--as=text']]:
            ret, out, err = self.sop_run_bytes(
                ['inline-sign', '--with-key-password=' + pw] + extra + [tsk1], data)
            self.assertEqual(ret, 0, err)
            self.assertIn(b'-----BEGIN PGP MESSAGE-----', out)
            ret, verify_out, verr = self.sop_run(['inline-verify', '--', cert1], out)
            self.assertEqual(ret, 0, verr)
            self.assertEqual(verify_out.replace('\r\n', '\n'), content)
        # unarmored binary inline-signed message
        ret, out, err = self.sop_run_bytes(
            ['inline-sign', '--no-armor', '--with-key-password=' + pw, tsk1], data)
        self.assertEqual(ret, 0, err)
        self.assertNotIn(b'-----BEGIN PGP', out)
        ret, verify_out, verr = self.sop_run(['inline-verify', '--', cert1], out)
        self.assertEqual(ret, 0, verr)
        self.assertEqual(verify_out.replace('\r\n', '\n'), content)
        # clearsigned message
        ret, out, err = self.sop_run_bytes(
            ['inline-sign', '--as=clearsigned', '--with-key-password=' + pw, tsk1], data)
        self.assertEqual(ret, 0, err)
        self.assertTrue(out.startswith(b'-----BEGIN PGP SIGNED MESSAGE-----'))
        ret, verify_out, verr = self.sop_run(['inline-verify', '--', cert1], out)
        self.assertEqual(ret, 0, verr)
        self.assertEqual(verify_out.replace('\r\n', '\n'), content)
        # --no-armor and --as=clearsigned are incompatible
        ret, _, err = self.sop_run_bytes(
            ['inline-sign', '--no-armor', '--as=clearsigned',
             '--with-key-password=' + pw, tsk1], data)
        self.assertEqual(ret, 83)
        # non-UTF-8 data requires binary signatures
        bad = b'\xff\xfe\n'
        for asopt in ['--as=text', '--as=clearsigned']:
            ret, _, err = self.sop_run_bytes(
                ['inline-sign', asopt, '--with-key-password=' + pw, tsk1], bad)
            self.assertEqual(ret, 53)
        ret, out, err = self.sop_run_bytes(
            ['inline-sign', '--with-key-password=' + pw, tsk1], bad)
        self.assertEqual(ret, 0, err)
        ret, _, err = self.sop_run_bytes(['inline-sign'], data)
        self.assertEqual(ret, 19)

    def test_generate_key(self):
        tsk, tsk2, cert, sig, tsk2dump = reg_workfiles(
            'gkey', '.tsk', '.tsk2', '.cert', '.sig', '.dump')
        ret, out, err = self.sop_run_bytes(
            ['generate-key', 'Generated Test <gen@rnp>', 'Generated Two <gen2@rnp>'])
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', out)
        with open(tsk, 'wb') as f:
            f.write(out)
        ret, certbytes, err = self.sop_run_bytes(['extract-cert'], out)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PUBLIC KEY BLOCK-----', certbytes)
        with open(cert, 'wb') as f:
            f.write(certbytes)
        # both user IDs are self-signed and valid
        for uid in ['Generated Test <gen@rnp>', 'Generated Two <gen2@rnp>']:
            ret, _, err = self.sop_run(['validate-userid', '--', uid, cert], certbytes)
            self.assertEqual(ret, 0, err)
        # sign and verify with the generated key
        payload = b'generated key test\n'
        ret, sigbytes, err = self.sop_run_bytes(['sign', tsk], payload)
        self.assertEqual(ret, 0, err)
        with open(sig, 'wb') as f:
            f.write(sigbytes)
        ret, _, verr = self.sop_run(['verify', sig, cert], payload)
        self.assertEqual(ret, 0, verr)
        # the default profile generates a primary key with an encryption subkey
        ret, dump, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', tsk])
        self.assertEqual(ret, 0)
        self.assertIn('Secret subkey', dump)
        # signing-only and unarmored output
        ret, out2, err = self.sop_run_bytes(
            ['generate-key', '--no-armor', '--signing-only', '--profile=compatibility',
             'Sign Only <signonly@rnp>'])
        self.assertEqual(ret, 0, err)
        self.assertNotIn(b'-----BEGIN PGP', out2)
        with open(tsk2, 'wb') as f:
            f.write(out2)
        ret, dump, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', tsk2])
        self.assertEqual(ret, 0)
        self.assertNotIn('Secret subkey', dump)
        # password-protected key requires the password for signing
        pw = reg_workfiles('gkey', '.pw')[0]
        write_fixture_file(pw)
        ret, tsk3, err = self.sop_run_bytes(
            ['generate-key', '--with-key-password=' + pw, 'Locked <locked@rnp>'])
        self.assertEqual(ret, 0, err)
        tsk3_path = reg_workfiles('gkey', '.locked.tsk')[0]
        with open(tsk3_path, 'wb') as f:
            f.write(tsk3)
        ret, _, _ = self.sop_run_bytes(['sign', tsk3_path], payload)
        self.assertEqual(ret, 67)
        ret, _, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, tsk3_path], payload)
        self.assertEqual(ret, 0, err)
        # error cases
        ret, _, _ = self.sop_run_bytes(['generate-key', '--profile=bogus', 'X <x@rnp>'])
        self.assertEqual(ret, 89)
        # zero USERIDs are permitted (draft section 5.2.1)
        ret, out, err = self.sop_run_bytes(['generate-key'])
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', out)

    def test_generate_key_profiles(self):
        pk_algs = rnp_pk_alg_names()
        have9580 = (RNP_CRYPTO_REFRESH and ('ED448' in pk_algs) and ('X448' in pk_algs))
        have9980 = (have9580 and RNP_PQC and ('ML-DSA-65+ED25519' in pk_algs) and
                    ('ML-KEM-768+X25519' in pk_algs))
        # rfc9580 profile: v6 ED448 primary + X448 encryption subkey, UID optional
        if have9580:
            prof_tsk = os.path.join(WORKDIR, 'gprof9580.tsk')
            ret, out, err = self.sop_run_bytes(['generate-key', '--profile=rfc9580'])
            self.assertEqual(ret, 0, err)
            self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', out)
            with open(prof_tsk, 'wb') as f:
                f.write(out)
            ret, dump, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', prof_tsk])
            self.assertEqual(ret, 0)
            self.assertIn('version: 6', dump)
            self.assertIn('Ed448', dump)
            self.assertIn('X448', dump)
            self.assertIn('SEIPD v2', dump)
            self.assertNotIn('User ID', dump)
            # performance is an alias for rfc9580
            alias_tsk = os.path.join(WORKDIR, 'gprof9580alias.tsk')
            ret, alias_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=performance'])
            self.assertEqual(ret, 0, err)
            with open(alias_tsk, 'wb') as f:
                f.write(alias_out)
            ret, alias_dump, _ = run_proc(
                RNP, ['--homedir', RNPDIR, '--list-packets', alias_tsk])
            self.assertEqual(ret, 0)
            self.assertIn('version: 6', alias_dump)
            self.assertIn('Ed448', alias_dump)
            self.assertIn('X448', alias_dump)
            # signing-only skips the encryption subkey
            ret, sign_only, err = self.sop_run_bytes(
                ['generate-key', '--profile=rfc9580', '--signing-only'])
            self.assertEqual(ret, 0, err)
            so_path = os.path.join(WORKDIR, 'gprof9580so.tsk')
            with open(so_path, 'wb') as f:
                f.write(sign_only)
            ret, so_dump, _ = run_proc(
                RNP, ['--homedir', RNPDIR, '--list-packets', so_path])
            self.assertEqual(ret, 0)
            self.assertIn('version: 6', so_dump)
            self.assertIn('Ed448', so_dump)
            self.assertNotIn('Secret subkey', so_dump)
            # sign/verify and encrypt/decrypt roundtrips using the generated key
            payload = b'profile key test\n'
            ret, sig, err = self.sop_run_bytes(['sign', prof_tsk], payload)
            self.assertEqual(ret, 0, err)
            sig_path = os.path.join(WORKDIR, 'gprof9580.sig')
            with open(sig_path, 'wb') as f:
                f.write(sig)
            ret, cert, err = self.sop_run(['extract-cert', prof_tsk])
            self.assertEqual(ret, 0, err)
            cert_path = os.path.join(WORKDIR, 'gprof9580.cert')
            with open(cert_path, 'w') as f:
                f.write(cert)
            ret, _, err = self.sop_run(['verify', sig_path, cert_path], payload)
            self.assertEqual(ret, 0, err)
            ret, enc, err = self.sop_run_bytes(['encrypt', '--', cert_path], payload)
            self.assertEqual(ret, 0, err)
            ret, dec, err = self.sop_run_bytes(['decrypt', prof_tsk], enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)
            # with a user ID and with multiple user IDs
            ret, uid_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=rfc9580', 'RFC 9580 <rfc9580@rnp>'])
            self.assertEqual(ret, 0, err)
            uid_path = os.path.join(WORKDIR, 'gprof9580uid.tsk')
            with open(uid_path, 'wb') as f:
                f.write(uid_out)
            ret, cert, err = self.sop_run(['extract-cert', uid_path])
            self.assertEqual(ret, 0, err)
            cert_path = os.path.join(WORKDIR, 'gprof9580uid.cert')
            with open(cert_path, 'w') as f:
                f.write(cert)
            ret, _, err = self.sop_run(
                ['validate-userid', '--', 'RFC 9580 <rfc9580@rnp>', cert_path], cert)
            self.assertEqual(ret, 0, err)
            ret, multi_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=rfc9580',
                 'Multi One <m1@rnp>', 'Multi Two <m2@rnp>'])
            self.assertEqual(ret, 0, err)
            multi_path = os.path.join(WORKDIR, 'gprof9580multi.tsk')
            with open(multi_path, 'wb') as f:
                f.write(multi_out)
            ret, multi_cert, err = self.sop_run(['extract-cert', multi_path])
            self.assertEqual(ret, 0, err)
            multi_cert_path = os.path.join(WORKDIR, 'gprof9580multi.cert')
            with open(multi_cert_path, 'w') as f:
                f.write(multi_cert)
            for uid in ['Multi One <m1@rnp>', 'Multi Two <m2@rnp>']:
                ret, _, err = self.sop_run(
                    ['validate-userid', '--', uid, multi_cert_path], multi_cert)
                self.assertEqual(ret, 0, err)
            # password protection is applied to the generated key
            pw = reg_workfiles('gprof', '.pw')[0]
            write_fixture_file(pw)
            ret, pw_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=rfc9580', '--with-key-password=' + pw,
                 'Locked 9580 <lock9580@rnp>'])
            self.assertEqual(ret, 0, err)
            pw_path = os.path.join(WORKDIR, 'gprof9580pw.tsk')
            with open(pw_path, 'wb') as f:
                f.write(pw_out)
            ret, _, _ = self.sop_run_bytes(['sign', pw_path], payload)
            self.assertEqual(ret, 67)
            ret, _, err = self.sop_run_bytes(
                ['sign', '--with-key-password=' + pw, pw_path], payload)
            self.assertEqual(ret, 0, err)
        else:
            for prof in ['rfc9580', 'performance']:
                ret, out, _ = self.sop_run_bytes(
                    ['generate-key', '--profile=' + prof, 'X <x@rnp>'])
                self.assertEqual(ret, 89)
                self.assertEqual(out, b'')
        # rfc9980 profile: v6 PQC primary + PQC encryption subkey, UID optional
        if have9980:
            pqc_tsk = os.path.join(WORKDIR, 'gprof9980.tsk')
            ret, out, err = self.sop_run_bytes(['generate-key', '--profile=rfc9980'])
            self.assertEqual(ret, 0, err)
            with open(pqc_tsk, 'wb') as f:
                f.write(out)
            ret, dump, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', pqc_tsk])
            self.assertEqual(ret, 0)
            self.assertIn('version: 6', dump)
            self.assertIn('ML-DSA-65 + Ed25519', dump)
            self.assertIn('ML-KEM-768 + X25519', dump)
            self.assertIn('SEIPD v2', dump)
            self.assertNotIn('User ID', dump)
            # security is an alias for rfc9980
            alias_tsk = os.path.join(WORKDIR, 'gprof9980alias.tsk')
            ret, alias_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=security'])
            self.assertEqual(ret, 0, err)
            with open(alias_tsk, 'wb') as f:
                f.write(alias_out)
            ret, alias_dump, _ = run_proc(
                RNP, ['--homedir', RNPDIR, '--list-packets', alias_tsk])
            self.assertEqual(ret, 0)
            self.assertIn('version: 6', alias_dump)
            self.assertIn('ML-DSA-65 + Ed25519', alias_dump)
            self.assertIn('ML-KEM-768 + X25519', alias_dump)
            # signing-only skips the encryption subkey
            ret, sign_only, err = self.sop_run_bytes(
                ['generate-key', '--profile=rfc9980', '--signing-only'])
            self.assertEqual(ret, 0, err)
            so_path = os.path.join(WORKDIR, 'gprof9980so.tsk')
            with open(so_path, 'wb') as f:
                f.write(sign_only)
            ret, so_dump, _ = run_proc(
                RNP, ['--homedir', RNPDIR, '--list-packets', so_path])
            self.assertEqual(ret, 0)
            self.assertIn('version: 6', so_dump)
            self.assertIn('ML-DSA-65 + Ed25519', so_dump)
            self.assertNotIn('Secret subkey', so_dump)
            # sign/verify and encrypt/decrypt roundtrips
            payload = b'pqc profile test\n'
            ret, sig, err = self.sop_run_bytes(['sign', pqc_tsk], payload)
            self.assertEqual(ret, 0, err)
            sig_path = os.path.join(WORKDIR, 'gprof9980.sig')
            with open(sig_path, 'wb') as f:
                f.write(sig)
            ret, cert, err = self.sop_run(['extract-cert', pqc_tsk])
            self.assertEqual(ret, 0, err)
            cert_path = os.path.join(WORKDIR, 'gprof9980.cert')
            with open(cert_path, 'w') as f:
                f.write(cert)
            ret, _, err = self.sop_run(['verify', sig_path, cert_path], payload)
            self.assertEqual(ret, 0, err)
            ret, enc, err = self.sop_run_bytes(['encrypt', '--', cert_path], payload)
            self.assertEqual(ret, 0, err)
            ret, dec, err = self.sop_run_bytes(['decrypt', pqc_tsk], enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)
            # password protection
            pw = reg_workfiles('gprof', '.pw')[0]
            write_fixture_file(pw)
            ret, pw_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=rfc9980', '--with-key-password=' + pw,
                 'Locked 9980 <lock9980@rnp>'])
            self.assertEqual(ret, 0, err)
            pw_path = os.path.join(WORKDIR, 'gprof9980pw.tsk')
            with open(pw_path, 'wb') as f:
                f.write(pw_out)
            ret, _, _ = self.sop_run_bytes(['sign', pw_path], payload)
            self.assertEqual(ret, 67)
            ret, _, err = self.sop_run_bytes(
                ['sign', '--with-key-password=' + pw, pw_path], payload)
            self.assertEqual(ret, 0, err)
        else:
            for prof in ['rfc9980', 'security']:
                ret, out, _ = self.sop_run_bytes(
                    ['generate-key', '--profile=' + prof, 'X <x@rnp>'])
                self.assertEqual(ret, 89)
                self.assertEqual(out, b'')
        # draft-dkg-openpgp-compat-2026-02 profile
        have_compat = (RNP_CRYPTO_REFRESH and RNP_PQC and
                       ('ML-KEM-768+X25519' in pk_algs))
        if have_compat:
            compat_tsk = os.path.join(WORKDIR, 'gprofcompat.tsk')
            ret, out, err = self.sop_run_bytes(
                ['generate-key', '--profile=draft-dkg-openpgp-compat-2026-02',
                 'Compat 2026 <compat@rnp>'])
            self.assertEqual(ret, 0, err)
            with open(compat_tsk, 'wb') as f:
                f.write(out)
            ret, dump, _ = run_proc(
                RNP, ['--homedir', RNPDIR, '--list-packets', compat_tsk])
            self.assertEqual(ret, 0)
            self.assertIn('version: 4', dump)
            self.assertNotIn('version: 6', dump)
            self.assertIn('public key algorithm: 19 (ECDSA)', dump)
            self.assertIn('ecc curve: NIST P-384', dump)
            self.assertIn('public key algorithm: 18 (ECDH)', dump)
            self.assertIn('ecdh curve: NIST P-384', dump)
            self.assertIn('ecdh hash algorithm: 9 (SHA384)', dump)
            self.assertIn('ecdh key wrap algorithm: 8', dump)
            self.assertIn('public key algorithm: 35 (ML-KEM-768 + X25519)', dump)
            self.assertIn('preferred symmetric algorithms: AES-256 (9)', dump)
            self.assertIn(':type 39, len 2', dump)
            self.assertIn('features: 0x09 ( mdc SEIPD v2 )', dump)
            self.assertIn('key flags: 0x03 ( certify sign )', dump)
            self.assertIn('key flags: 0x0c ( encrypt_comm encrypt_storage )', dump)
            self.assertGreaterEqual(dump.count('hash algorithm: 9 (SHA384)'), 3)
            self.assertGreaterEqual(
                dump.count('key expiration time: 63072000 seconds (730 days)'), 3)
            self.assertIn('Compat 2026 <compat@rnp>', dump)
            # signing-only keeps the ECDSA primary without encryption subkeys
            ret, so_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=draft-dkg-openpgp-compat-2026-02',
                 '--signing-only', 'Sign Only <signonly@rnp>'])
            self.assertEqual(ret, 0, err)
            so_path = os.path.join(WORKDIR, 'gprofcompatso.tsk')
            with open(so_path, 'wb') as f:
                f.write(so_out)
            ret, so_dump, _ = run_proc(
                RNP, ['--homedir', RNPDIR, '--list-packets', so_path])
            self.assertEqual(ret, 0)
            self.assertIn('public key algorithm: 19 (ECDSA)', so_dump)
            self.assertNotIn('Secret subkey', so_dump)
            # sign/verify and encrypt/decrypt roundtrip
            payload = b'compat 2026 profile test\n'
            ret, sig, err = self.sop_run_bytes(['sign', compat_tsk], payload)
            self.assertEqual(ret, 0, err)
            sig_path = os.path.join(WORKDIR, 'gprofcompat.sig')
            with open(sig_path, 'wb') as f:
                f.write(sig)
            ret, cert, err = self.sop_run(['extract-cert', compat_tsk])
            self.assertEqual(ret, 0, err)
            cert_path = os.path.join(WORKDIR, 'gprofcompat.cert')
            with open(cert_path, 'w') as f:
                f.write(cert)
            ret, _, err = self.sop_run(['verify', sig_path, cert_path], payload)
            self.assertEqual(ret, 0, err)
            ret, enc, err = self.sop_run_bytes(['encrypt', '--', cert_path], payload)
            self.assertEqual(ret, 0, err)
            ret, dec, err = self.sop_run_bytes(['decrypt', compat_tsk], enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)
            # multiple user IDs stay valid
            ret, multi_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=draft-dkg-openpgp-compat-2026-02',
                 'Compat One <c1@rnp>', 'Compat Two <c2@rnp>'])
            self.assertEqual(ret, 0, err)
            multi_path = os.path.join(WORKDIR, 'gprofcompatmulti.tsk')
            with open(multi_path, 'wb') as f:
                f.write(multi_out)
            ret, multi_cert, err = self.sop_run(['extract-cert', multi_path])
            self.assertEqual(ret, 0, err)
            multi_cert_path = os.path.join(WORKDIR, 'gprofcompatmulti.cert')
            with open(multi_cert_path, 'w') as f:
                f.write(multi_cert)
            for uid in ['Compat One <c1@rnp>', 'Compat Two <c2@rnp>']:
                ret, _, err = self.sop_run(
                    ['validate-userid', '--', uid, multi_cert_path], multi_cert)
                self.assertEqual(ret, 0, err)
            # password protection
            pw = reg_workfiles('gprof', '.pw')[0]
            write_fixture_file(pw)
            ret, pw_out, err = self.sop_run_bytes(
                ['generate-key', '--profile=draft-dkg-openpgp-compat-2026-02',
                 '--with-key-password=' + pw, 'Locked Compat <lockcompat@rnp>'])
            self.assertEqual(ret, 0, err)
            pw_path = os.path.join(WORKDIR, 'gprofcompatpw.tsk')
            with open(pw_path, 'wb') as f:
                f.write(pw_out)
            ret, _, _ = self.sop_run_bytes(['sign', pw_path], payload)
            self.assertEqual(ret, 67)
            ret, _, err = self.sop_run_bytes(
                ['sign', '--with-key-password=' + pw, pw_path], payload)
            self.assertEqual(ret, 0, err)
        else:
            ret, out, _ = self.sop_run_bytes(
                ['generate-key', '--profile=draft-dkg-openpgp-compat-2026-02', 'X <x@rnp>'])
            self.assertEqual(ret, 89)
            self.assertEqual(out, b'')

    def test_revoke_key(self):
        tsk = self.write_keyfile('rev.tsk', self.UID1, secret=True)
        pw = reg_workfiles('rev', '.pw')[0]
        write_fixture_file(pw)
        data = read_file_bytes(tsk)
        ret, _, err = self.sop_run_bytes(['revoke-key'], data)
        self.assertEqual(ret, 67)
        ret, out, err = self.sop_run_bytes(['revoke-key', '--with-key-password=' + pw], data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PUBLIC KEY BLOCK-----', out)
        ret, outbin, err = self.sop_run_bytes(
            ['revoke-key', '--no-armor', '--with-key-password=' + pw], data)
        self.assertEqual(ret, 0, err)
        self.assertNotIn(b'-----BEGIN PGP', outbin)
        ret, _, err = self.sop_run_bytes(['revoke-key'], b'not a key')
        self.assertEqual(ret, 41)

    def test_certify_userid(self):
        alice_cert = self.write_keyfile('ctl.alice.cert', self.UID1)
        bob_cert = self.write_keyfile('ctl.bob.cert', self.UID2)
        bob_tsk = self.write_keyfile('ctl.bob.tsk', self.UID2, secret=True)
        out_cert = reg_workfiles('ctl', '.cert')[0]
        pw = reg_workfiles('ctl', '.pw')[0]
        write_fixture_file(pw)
        alice_data = read_file_bytes(alice_cert)
        # locked certification key without a password
        ret, _, err = self.sop_run_bytes(
            ['certify-userid', '--userid=' + self.UID1, bob_tsk], alice_data)
        self.assertEqual(ret, 67)
        # certify Alice's user ID with Bob's key
        ret, out, err = self.sop_run_bytes(
            ['certify-userid', '--userid=' + self.UID1, '--with-key-password=' + pw,
             bob_tsk], alice_data)
        self.assertEqual(ret, 0, err)
        with open(out_cert, 'wb') as f:
            f.write(out)
        ret, _, err = self.sop_run(['validate-userid', '--', self.UID1, bob_cert], out)
        self.assertEqual(ret, 0, err)
        # --no-require-self-sig accepts an existing user ID as well
        ret, out2, err = self.sop_run_bytes(
            ['certify-userid', '--no-require-self-sig', '--userid=' + self.UID1,
             '--with-key-password=' + pw, bob_tsk], alice_data)
        self.assertEqual(ret, 0, err)
        ret, _, err = self.sop_run(['validate-userid', '--', self.UID1, bob_cert], out2)
        self.assertEqual(ret, 0, err)
        # a user ID that is not on the certificate
        ret, _, _ = self.sop_run_bytes(
            ['certify-userid', '--userid=No Such <no@rnp>',
             '--with-key-password=' + pw, bob_tsk], alice_data)
        self.assertEqual(ret, 107)
        # missing arguments
        ret, _, _ = self.sop_run_bytes(
            ['certify-userid', '--with-key-password=' + pw, bob_tsk], alice_data)
        self.assertEqual(ret, 19)
        ret, _, _ = self.sop_run_bytes(
            ['certify-userid', '--userid=' + self.UID1], alice_data)
        self.assertEqual(ret, 19)
        # public certificate where a secret key is expected
        ret, _, _ = self.sop_run_bytes(
            ['certify-userid', '--userid=' + self.UID1, alice_cert], alice_data)
        self.assertEqual(ret, 41)

    def test_certify_userid_add_uid(self):
        alice_cert = self.write_keyfile('cua.alice.cert', self.UID1)
        alice_tsk = self.write_keyfile('cua.alice.tsk', self.UID1, secret=True)
        bob_tsk = self.write_keyfile('cua.bob.tsk', self.UID2, secret=True)
        pw = reg_workfiles('cua', '.pw')[0]
        write_fixture_file(pw)
        alice_data = read_file_bytes(alice_cert)
        new_uid = 'Alice New <alice.new@rnp>'
        third_uid = 'Alice Third <alice.third@rnp>'
        # the keyholder can self-certify a new User ID without --no-require-self-sig
        ret, out, err = self.sop_run_bytes(
            ['certify-userid', '--userid=' + new_uid, '--with-key-password=' + pw,
             alice_tsk], alice_data)
        self.assertEqual(ret, 0, err)
        self_path = os.path.join(WORKDIR, 'cua.self.cert')
        with open(self_path, 'wb') as f:
            f.write(out)
        # the new User ID is valid and self-signed; the original is preserved
        for uid in [new_uid, self.UID1]:
            ret, _, err = self.sop_run(['validate-userid', '--', uid, self_path], out)
            self.assertEqual(ret, 0, err)
        ret, lp, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', self_path])
        self.assertEqual(ret, 0, err)
        self.assertIn(new_uid, lp)
        self.assertIn(self.UID1, lp)
        # the draft example updates the secret key through update-key --merge-certs
        ret, upd, err = self.sop_run_bytes(
            ['update-key', '--merge-certs', self_path], read_file_bytes(alice_tsk))
        self.assertEqual(ret, 0, err)
        updated = os.path.join(WORKDIR, 'cua.updated.tsk')
        with open(updated, 'wb') as f:
            f.write(upd)
        ret, upd_cert, err = self.sop_run(['extract-cert', updated])
        self.assertEqual(ret, 0, err)
        upd_cert_path = os.path.join(WORKDIR, 'cua.updated.cert')
        with open(upd_cert_path, 'w') as f:
            f.write(upd_cert)
        ret, _, err = self.sop_run(['validate-userid', '--', new_uid, upd_cert_path],
                                   upd_cert)
        self.assertEqual(ret, 0, err)
        # a locked keyholder key still fails with KEY_IS_PROTECTED
        ret, out, err = self.sop_run_bytes(
            ['certify-userid', '--userid=' + new_uid, alice_tsk], alice_data)
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        # a third party cannot add a missing User ID without --no-require-self-sig
        ret, out, err = self.sop_run_bytes(
            ['certify-userid', '--userid=' + third_uid, '--with-key-password=' + pw,
             bob_tsk], alice_data)
        self.assertEqual(ret, 107)
        self.assertEqual(out, b'')
        # with --no-require-self-sig the third party adds the missing User ID and
        # certifies it directly, without any self-signature on the new User ID
        ret, out, err = self.sop_run_bytes(
            ['certify-userid', '--no-require-self-sig', '--userid=' + third_uid,
             '--with-key-password=' + pw, bob_tsk], alice_data)
        self.assertEqual(ret, 0, err)
        third_path = os.path.join(WORKDIR, 'cua.third.cert')
        with open(third_path, 'wb') as f:
            f.write(out)
        ret, lp, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', third_path])
        self.assertEqual(ret, 0, err)
        self.assertIn(third_uid, lp)
        self.assertIn('Generic User ID certification', lp)
        # --no-require-self-sig on the keyholder's own certificate also works
        ret, out, err = self.sop_run_bytes(
            ['certify-userid', '--no-require-self-sig', '--userid=' + new_uid,
             '--with-key-password=' + pw, alice_tsk], alice_data)
        self.assertEqual(ret, 0, err)
        self_path2 = os.path.join(WORKDIR, 'cua.self2.cert')
        with open(self_path2, 'wb') as f:
            f.write(out)
        for uid in [new_uid, self.UID1]:
            ret, _, err = self.sop_run(['validate-userid', '--', uid, self_path2], out)
            self.assertEqual(ret, 0, err)

    def test_merge_certs(self):
        alice_cert = self.write_keyfile('mrg.alice.cert', self.UID1)
        bob_cert = self.write_keyfile('mrg.bob.cert', self.UID2)
        bob_tsk = self.write_keyfile('mrg.bob.tsk', self.UID2, secret=True)
        certified, merged = reg_workfiles('mrg', '.certified.cert', '.merged.cert')
        pw = reg_workfiles('mrg', '.pw')[0]
        write_fixture_file(pw)
        alice_data = read_file_bytes(alice_cert)
        # certify Alice's UID with Bob's key
        ret, cert_out, err = self.sop_run_bytes(
            ['certify-userid', '--userid=' + self.UID1, '--with-key-password=' + pw,
             bob_tsk], alice_data)
        self.assertEqual(ret, 0, err)
        with open(certified, 'wb') as f:
            f.write(cert_out)
        # the original certificate has no certification from Bob
        ret, _, _ = self.sop_run(['validate-userid', '--', self.UID1, bob_cert], alice_data)
        self.assertEqual(ret, 107)
        # merge the certified certificate into the original certificate
        ret, out, err = self.sop_run_bytes(['merge-certs', certified], alice_data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PUBLIC KEY BLOCK-----', out)
        with open(merged, 'wb') as f:
            f.write(out)
        ret, _, err = self.sop_run(['validate-userid', '--', self.UID1, bob_cert], out)
        self.assertEqual(ret, 0, err)
        # unrelated command-line certificates are ignored; only stdin certs are emitted
        ret, out_bin, err = self.sop_run_bytes(
            ['merge-certs', '--no-armor', certified, bob_cert], alice_data)
        self.assertEqual(ret, 0, err)
        self.assertNotIn(b'-----BEGIN PGP', out_bin)
        self.assertIn(b'sopv-alice@rnp', out_bin)
        self.assertNotIn(b'sopv-bob@rnp', out_bin)
        ret, _, err = self.sop_run(['validate-userid', '--', self.UID1, bob_cert], out_bin)
        self.assertEqual(ret, 0, err)
        # duplicate input certificates are merged into one certificate
        ret, out2, err = self.sop_run_bytes(
            ['merge-certs', certified], alice_data + cert_out)
        self.assertEqual(ret, 0, err)
        ret, _, err = self.sop_run(['validate-userid', '--', self.UID1, bob_cert], out2)
        self.assertEqual(ret, 0, err)
        # invalid input and secret keys where certificates are expected
        ret, _, _ = self.sop_run_bytes(['merge-certs'], b'hello')
        self.assertEqual(ret, 41)
        ret, _, _ = self.sop_run_bytes(['merge-certs'], read_file_bytes(bob_tsk))
        self.assertEqual(ret, 41)

    def test_merge_certs_equivalence(self):
        if not RNP_CRYPTO_REFRESH:
            self.skipTest('No crypto-refresh support')
        targets = data_path('rnpsop/equiv_targets.asc')
        david = data_path('rnpsop/equiv_david.asc')
        alice = data_path('rnpsop/equiv_alice.asc')
        bob_cert = self.write_keyfile('mrg.eq.bob.cert', self.UID2)
        david_data = read_file_bytes(david)
        targets_data = read_file_bytes(targets)
        alice_data = read_file_bytes(alice)
        # one member of an Identity Equivalence Set on standard input includes
        # the linked member named on the command line
        ret, out, err = self.sop_run_bytes(['merge-certs', targets], david_data)
        self.assertEqual(ret, 0, err)
        self.assertEqual(out.count(b'BEGIN PGP PUBLIC KEY BLOCK'), 2)
        # and the set is included regardless of which member is on standard input
        ret, out2, err = self.sop_run_bytes(['merge-certs', david], targets_data)
        self.assertEqual(ret, 0, err)
        self.assertEqual(out2.count(b'BEGIN PGP PUBLIC KEY BLOCK'), 2)
        # transitive closure: Alice is equivalent to David, David to Bob, while
        # Alice and Bob are not directly equivalent; all three are emitted
        ret, out3, err = self.sop_run_bytes(['merge-certs', targets], alice_data)
        self.assertEqual(ret, 0, err)
        self.assertEqual(out3.count(b'BEGIN PGP PUBLIC KEY BLOCK'), 3)
        out3_path = os.path.join(WORKDIR, 'mrg.eq.set.cert')
        with open(out3_path, 'wb') as f:
            f.write(out3)
        ret, lp, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', out3_path])
        self.assertEqual(ret, 0, err)
        for uid in ['Alice Lovelace <alice@openpgp.example>',
                    'Bob Babbage <bob@openpgp.example>',
                    'David Deluxe <david@openpgp.example>']:
            self.assertIn(uid, lp)
        # unrelated command-line certificates are still ignored
        ret, out4, err = self.sop_run_bytes(['merge-certs', bob_cert], david_data)
        self.assertEqual(ret, 0, err)
        self.assertEqual(out4.count(b'BEGIN PGP PUBLIC KEY BLOCK'), 1)
        ret, out5, err = self.sop_run_bytes(['merge-certs', targets, bob_cert], david_data)
        self.assertEqual(ret, 0, err)
        self.assertEqual(out5.count(b'BEGIN PGP PUBLIC KEY BLOCK'), 2)

    def test_update_key(self):
        # weak self-signatures (SHA1) are upgraded to SHA256
        tsk_data = read_file_bytes(data_path('keyrings/7/secring.gpg'))
        ret, updated, err = self.sop_run_bytes(['update-key'], tsk_data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', updated)
        updpath = os.path.join(WORKDIR, 'upd7.tsk')
        with open(updpath, 'wb') as f:
            f.write(updated)
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', updpath])
        self.assertEqual(ret, 0, err)
        self.assertNotIn('hash algorithm: 2 (SHA1)', out)
        self.assertIn('hash algorithm: 8 (SHA256)', out)
        # no-armor output is raw OpenPGP data and parses back
        ret, raw, err = self.sop_run_bytes(['update-key', '--no-armor'], tsk_data)
        self.assertEqual(ret, 0, err)
        self.assertNotIn(b'-----BEGIN PGP', raw)
        rawpath = os.path.join(WORKDIR, 'upd7.raw.tsk')
        with open(rawpath, 'wb') as f:
            f.write(raw)
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', rawpath])
        self.assertEqual(ret, 0, err)
        self.assertIn('Secret key packet', out)
        # running again is idempotent
        ret, updated2, err = self.sop_run_bytes(['update-key'], updated)
        self.assertEqual(ret, 0, err)
        self.assertEqual(updated, updated2)
        # accepted compatibility options are no-ops
        ret, _, err = self.sop_run_bytes(
            ['update-key', '--revoke-deprecated-keys', '--no-added-capabilities'], tsk_data)
        self.assertEqual(ret, 0, err)
        # multiple secret keys in one armored input are all updated
        multi_key = self.write_keyfile('upd.multi.tsk', self.UID1, secret=True)
        with open(multi_key, 'rb') as f:
            multi_in = updated + f.read()
        ret, multi_out, err = self.sop_run_bytes(['update-key'], multi_in)
        self.assertEqual(ret, 0, err)
        self.assertEqual(multi_out.count(b'-----BEGIN PGP PRIVATE KEY BLOCK-----'), 2)
        # unrelated certificates are ignored; certificates certifying the key are merged
        alice = data_path('rnpsop/alice_certified.asc')
        ret, merged, err = self.sop_run_bytes(['update-key', '--merge-certs', alice],
                                              tsk_data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', merged)
        alice_tsk = self.write_keyfile('upd.alice.tsk', self.UID1, secret=True)
        bob_tsk = self.write_keyfile('upd.bob.tsk', self.UID2, secret=True)
        alice_cert = self.write_keyfile('upd.alice.cert', self.UID1)
        bob_cert = self.write_keyfile('upd.bob.cert', self.UID2)
        pw = reg_workfiles('updmrg', '.pw')[0]
        write_fixture_file(pw)
        ret, certified, err = self.sop_run_bytes(
            ['certify-userid', '--userid=' + self.UID1, '--with-key-password=' + pw,
             bob_tsk], read_file_bytes(alice_cert))
        self.assertEqual(ret, 0, err)
        ret, _, _ = self.sop_run(['validate-userid', '--', self.UID1, bob_cert],
                                 read_file_bytes(alice_cert))
        self.assertEqual(ret, 107)
        certs = os.path.join(WORKDIR, 'upd.merge.certs.asc')
        with open(certs, 'wb') as f:
            f.write(certified + read_file_bytes(bob_cert))
        ret, merged_tsk, err = self.sop_run_bytes(
            ['update-key', '--merge-certs', certs], read_file_bytes(alice_tsk))
        self.assertEqual(ret, 0, err)
        merged_path = os.path.join(WORKDIR, 'upd.merged.tsk')
        with open(merged_path, 'wb') as f:
            f.write(merged_tsk)
        ret, merged_pub, err = self.sop_run(['extract-cert', merged_path])
        self.assertEqual(ret, 0, err)
        ret, _, err = self.sop_run(['validate-userid', '--', self.UID1, bob_cert],
                                   merged_pub)
        self.assertEqual(ret, 0, err)
        # secret material is not accepted as --merge-certs input
        ret, out, _ = self.sop_run_bytes(
            ['update-key', '--merge-certs', bob_tsk], read_file_bytes(alice_tsk))
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        # ...including when the CERTS input repeats a secret key already
        # imported from the standard input KEYS
        ret, out, _ = self.sop_run_bytes(
            ['update-key', '--merge-certs', alice_tsk], read_file_bytes(alice_tsk))
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')

        # expiration renewal on a freshly generated expiring key
        home = os.path.join(WORKDIR, 'updhome')
        os.mkdir(home, 0o700)
        uid = 'update-key@rnp'
        ret, _, err = run_proc(RNPK, ['--homedir', home, '--password=',
                                      '--userid', uid, '--generate-key'])
        self.assertEqual(ret, 0, err)
        ret, _, err = run_proc(RNPK, ['--homedir', home, '--notty', '--edit-key',
                                      '--set-expire', '10m', uid])
        self.assertEqual(ret, 0, err)
        ret, tsk, err = run_proc(RNPK, ['--homedir', home, '--secret',
                                        '--export-key', uid])
        self.assertEqual(ret, 0, err)
        before = os.path.join(WORKDIR, 'upd.before.tsk')
        with open(before, 'w') as f:
            f.write(tsk)
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', before])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'key expiration time: 26784000 seconds')
        ret, renewed, err = self.sop_run_bytes(['update-key'], tsk)
        self.assertEqual(ret, 0, err)
        after = os.path.join(WORKDIR, 'upd.after.tsk')
        with open(after, 'wb') as f:
            f.write(renewed)
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', after])
        self.assertEqual(ret, 0, err)
        self.assertNotIn('key expiration time: 26784000 seconds', out)
        self.assertRegex(out, r'key expiration time: 630720\d\d seconds')
        # renewed key is stable on the next run
        ret, renewed2, err = self.sop_run_bytes(['update-key'], renewed)
        self.assertEqual(ret, 0, err)
        self.assertEqual(renewed, renewed2)

        # locked expiring key needs the matching password, emits nothing on failure
        ret, locked, err = self.sop_run_bytes(
            ['change-key-password', '--new-key-password=@ENV:UPD_PW'], tsk,
            extra_env={'UPD_PW': 'updatepass'})
        self.assertEqual(ret, 0, err)
        ret, out, err = self.sop_run_bytes(['update-key'], locked)
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        ret, out, err = self.sop_run_bytes(
            ['update-key', '--with-key-password=@ENV:BAD'], locked,
            extra_env={'BAD': 'wrong'})
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        ret, unlocked_upd, err = self.sop_run_bytes(
            ['update-key', '--with-key-password=@ENV:UPD_PW'], locked,
            extra_env={'UPD_PW': 'updatepass'})
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', unlocked_upd)
        unlocked_path = os.path.join(WORKDIR, 'upd.unlocked.tsk')
        with open(unlocked_path, 'wb') as f:
            f.write(unlocked_upd)
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', unlocked_path])
        self.assertEqual(ret, 0, err)
        self.assertNotIn('key expiration time: 26784000 seconds', out)
        self.assertRegex(out, r'key expiration time: 630720\d\d seconds')
        # renewed key stays unlockable with the same password
        ret, _, err = self.sop_run(
            ['sign', '--with-key-password=@ENV:UPD_PW', unlocked_path], b'payload',
            extra_env={'UPD_PW': 'updatepass'})
        self.assertEqual(ret, 0, err)
        # multiple password candidates are tried in order
        ret, _, err = self.sop_run_bytes(
            ['update-key', '--with-key-password=@ENV:BAD',
             '--with-key-password=@ENV:UPD_PW'], locked,
            extra_env={'BAD': 'wrong', 'UPD_PW': 'updatepass'})
        self.assertEqual(ret, 0, err)

        # weak or unsupported primary keys are rejected with PRIMARY_KEY_BAD
        ret, out, err = self.sop_run_bytes(
            ['update-key'], read_file_bytes(data_path('keyrings/1/secring.gpg')))
        self.assertEqual(ret, 103)
        self.assertEqual(out, b'')
        # signing-only keys require --signing-only
        ret, so_tsk, err = self.sop_run_bytes(['generate-key', '--signing-only', 'so@rnp'])
        self.assertEqual(ret, 0, err)
        ret, out, _ = self.sop_run_bytes(['update-key'], so_tsk)
        self.assertEqual(ret, 103)
        self.assertEqual(out, b'')
        ret, so_upd, err = self.sop_run_bytes(['update-key', '--signing-only'], so_tsk)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', so_upd)

        # invalid input and option errors
        ret, out, _ = self.sop_run_bytes(['update-key'], b'not a key')
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        ret, out, _ = self.sop_run_bytes(
            ['update-key'], read_file_bytes(data_path('rnpsop/alice_certified.asc')))
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        ret, out, _ = self.sop_run_bytes(['update-key'], b'')
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        ret, _, _ = self.sop_run_bytes(['update-key', '--bogus'], tsk_data)
        self.assertEqual(ret, 37)
        ret, _, _ = self.sop_run_bytes(['update-key', '--merge-certs'], tsk_data)
        self.assertEqual(ret, 19)
        ret, out, _ = self.sop_run_bytes(
            ['update-key', '--merge-certs', os.path.join(WORKDIR, 'missing.asc')],
            tsk_data)
        self.assertEqual(ret, 61)
        self.assertEqual(out, b'')
        # the default update-key profile is supported and other profiles are not
        ret, out, err = self.sop_run_bytes(['update-key', '--profile=default'], tsk_data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', out)
        for profile in ['rfc4880', 'bogus']:
            ret, out, err = self.sop_run_bytes(
                ['update-key', '--profile=' + profile], tsk_data)
            self.assertEqual(ret, 89)
            self.assertEqual(out, b'')

    def test_change_key_password(self):
        tsk_clear, tsk_locked, tsk_changed = reg_workfiles(
            'chpw', '.clear.tsk', '.locked.tsk', '.changed.tsk')
        pw = reg_workfiles('chpw', '.pw')[0]
        write_fixture_file(pw)
        ret, tsk, err = self.sop_run_bytes(['generate-key', 'Change Pass <chpw@rnp>'])
        self.assertEqual(ret, 0, err)
        with open(tsk_clear, 'wb') as f:
            f.write(tsk)
        content = b'change password test\n'
        # signing with an unprotected key needs no password
        ret, _, err = self.sop_run_bytes(['sign', tsk_clear], content)
        self.assertEqual(ret, 0, err)
        # add a password
        ret, out, err = self.sop_run_bytes(
            ['change-key-password', '--new-key-password=' + pw], tsk)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', out)
        with open(tsk_locked, 'wb') as f:
            f.write(out)
        ret, _, _ = self.sop_run_bytes(['sign', tsk_locked], content)
        self.assertEqual(ret, 67)
        ret, _, err = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, tsk_locked], content)
        self.assertEqual(ret, 0, err)
        # wrong old password
        ret, _, _ = self.sop_run_bytes(
            ['change-key-password', '--old-key-password=@ENV:BAD',
             '--new-key-password=' + pw], out, extra_env={'BAD': 'wrong'})
        self.assertEqual(ret, 67)
        # change the password
        ret, changed, err = self.sop_run_bytes(
            ['change-key-password', '--old-key-password=' + pw,
             '--new-key-password=@ENV:NEWPW'], out, extra_env={'NEWPW': 'newpass'})
        self.assertEqual(ret, 0, err)
        with open(tsk_changed, 'wb') as f:
            f.write(changed)
        ret, _, _ = self.sop_run_bytes(
            ['sign', '--with-key-password=' + pw, tsk_changed], content)
        self.assertEqual(ret, 67)
        ret, _, err = self.sop_run_bytes(
            ['sign', '--with-key-password=@ENV:NEWPW', tsk_changed], content,
            extra_env={'NEWPW': 'newpass'})
        self.assertEqual(ret, 0, err)
        # remove the password
        ret, cleared, err = self.sop_run_bytes(
            ['change-key-password', '--old-key-password=@ENV:NEWPW'], changed,
            extra_env={'NEWPW': 'newpass'})
        self.assertEqual(ret, 0, err)
        with open(tsk_clear, 'wb') as f:
            f.write(cleared)
        ret, _, err = self.sop_run_bytes(['sign', tsk_clear], content)
        self.assertEqual(ret, 0, err)
        # invalid input
        ret, _, _ = self.sop_run_bytes(['change-key-password'], b'not a key')
        self.assertEqual(ret, 41)

    def test_encrypt_decrypt_key(self):
        cert = self.write_keyfile('enc.alice.cert', self.UID1)
        tsk = self.write_keyfile('enc.alice.tsk', self.UID1, secret=True)
        pw = reg_workfiles('enc', '.pw')[0]
        write_fixture_file(pw)
        src = reg_workfiles('enc', '.txt')[0]
        random_text(src, 1000)
        data = read_file_bytes(src)

        # encrypt to a certificate and decrypt with its secret key
        ret, enc, err = self.sop_run_bytes(['encrypt', cert], data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP MESSAGE-----', enc)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, tsk], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, data)

        # binary output without armor
        ret, encbin, err = self.sop_run_bytes(['encrypt', '--no-armor', cert], data)
        self.assertEqual(ret, 0, err)
        self.assertNotIn(b'-----BEGIN PGP MESSAGE-----', encbin)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, tsk], encbin)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, data)

        # signed and encrypted, then decrypted with signature verification
        payload = b'encrypt and sign test\n'
        ret, senc, err = self.sop_run_bytes(
            ['encrypt', '--sign-with=' + tsk, '--with-key-password=' + pw, cert],
            payload)
        self.assertEqual(ret, 0, err)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, tsk], senc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        vout = reg_workfiles('enc', '.ver')[0]
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verifications-out=' + vout,
             '--verify-with=' + cert, tsk], senc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        lines = read_file_bytes(vout).decode(CONSOLE_ENCODING).splitlines()
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], self.RE_VERIFICATIONS)
        self.assertIn('mode:binary', lines[0])
        self.assertIn(json.dumps(cert), lines[0])

        # an unrelated verification certificate yields an empty result, still exit 0
        other = self.write_keyfile('enc.bob.cert', self.UID2)
        vout2 = reg_workfiles('enc', '.ver2')[0]
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verifications-out=' + vout2,
             '--verify-with=' + other, tsk], senc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        self.assertEqual(read_file_bytes(vout2), b'')

        # time window filtering
        vout3 = reg_workfiles('enc', '.ver3')[0]
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verifications-out=' + vout3,
             '--verify-with=' + cert, '--verify-not-after=2000-01-01T00:00:00Z', tsk],
            senc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        self.assertEqual(read_file_bytes(vout3), b'')
        vout3b = reg_workfiles('enc', '.ver3b')[0]
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verifications-out=' + vout3b,
             '--verify-with=' + cert, '--verify-not-before=2000-01-01T00:00:00Z', tsk],
            senc)
        self.assertEqual(ret, 0, err)
        self.assertNotEqual(len(read_file_bytes(vout3b)), 0)

        # text mode creates a text literal and text signatures
        tpayload = b'line one\r\nline two\r\n'
        ret, tenc, err = self.sop_run_bytes(
            ['encrypt', '--as=text', '--sign-with=' + tsk, '--with-key-password=' + pw,
             cert], tpayload)
        self.assertEqual(ret, 0, err)
        vout4 = reg_workfiles('enc', '.ver4')[0]
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verifications-out=' + vout4,
             '--verify-with=' + cert, tsk], tenc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, tpayload)
        self.assertIn('mode:text', read_file_bytes(vout4).decode(CONSOLE_ENCODING))
        ret, _, _ = self.sop_run_bytes(['encrypt', '--as=text', cert], b'\xff\xfe')
        self.assertEqual(ret, 53)

        # v6 certificate: SEIPDv2 with padding is authenticated completely
        if RNP_CRYPTO_REFRESH:
            v6cert = data_path('RFC9580/A.3.transferable-pubkey-v6.asc')
            v6tsk = data_path('RFC9580/A.4.transferable-seckey-v6.asc')
            v6data = b'v' * 65400
            ret, v6enc, err = self.sop_run_bytes(['encrypt', v6cert], v6data)
            self.assertEqual(ret, 0, err)
            ret, v6enc_default, err = self.sop_run_bytes(
                ['encrypt', '--profile=default', v6cert], v6data)
            self.assertEqual(ret, 0, err)
            ret, v6dec, err = self.sop_run_bytes(['decrypt', v6tsk], v6enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(v6dec, v6data)
            ret, v6dec, err = self.sop_run_bytes(['decrypt', v6tsk], v6enc_default)
            self.assertEqual(ret, 0, err)
            self.assertEqual(v6dec, v6data)

        # --for modes and profiles
        for mode in ['any', 'storage', 'communications']:
            ret, out, err = self.sop_run_bytes(['encrypt', '--for=' + mode, cert], payload)
            self.assertEqual(ret, 0, err)
            ret, dec, err = self.sop_run_bytes(
                ['decrypt', '--with-key-password=' + pw, tsk], out)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)
        ret, _, _ = self.sop_run_bytes(['encrypt', '--for=bogus', cert], payload)
        self.assertEqual(ret, 41)
        for profile in ['default', 'compatibility', 'rfc4880', 'librepgp',
                        'librepgp-compatibility', 'v5']:
            ret, _, err = self.sop_run_bytes(['encrypt', '--profile=' + profile, cert],
                                             payload)
            self.assertEqual(ret, 0, err)
        for profile in ['performance', 'security', 'rfc9580', 'rfc9980']:
            ret, _, err = self.sop_run_bytes(['encrypt', '--profile=' + profile, cert],
                                             payload)
            self.assertEqual(ret, 17, err)
        ret, _, _ = self.sop_run_bytes(['encrypt', '--profile=bogus', cert], payload)
        self.assertEqual(ret, 89)
        ret, out, err = self.sop_run(['list-profiles', 'encrypt'])
        self.assertEqual(ret, 0, err)
        self.assertIn('default:', out)
        for alias in ['compatibility', 'performance', 'security', 'rfc4880', 'rfc9580',
                      'rfc9980', 'librepgp']:
            self.assertIn(alias, out)

        # argument errors
        ret, _, _ = self.sop_run_bytes(['encrypt'], payload)
        self.assertEqual(ret, 19)
        ret, _, _ = self.sop_run_bytes(['encrypt', tsk], payload)
        self.assertEqual(ret, 41)
        ret, _, _ = self.sop_run_bytes(
            ['encrypt', os.path.join(WORKDIR, 'no-such-cert.asc')], payload)
        self.assertEqual(ret, 61)
        ret, _, _ = self.sop_run_bytes(['encrypt', '--sign-with=' + tsk, cert], payload)
        self.assertEqual(ret, 67)

    def test_encrypt_decrypt_password(self):
        pw = reg_workfiles('encp', '.pw')[0]
        write_fixture_file(pw)
        cert = self.write_keyfile('encp.alice.cert', self.UID1)
        tsk = self.write_keyfile('encp.alice.tsk', self.UID1, secret=True)
        payload = b'password protected data\n'

        ret, enc, err = self.sop_run_bytes(['encrypt', '--with-password=' + pw], payload)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP MESSAGE-----', enc)
        # trailing newline in the password file is trimmed on encryption
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:PW'], enc, extra_env={'PW': 'password'})
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        # and the decrypt side retries with trailing whitespace removed
        ret, dec, err = self.sop_run_bytes(['decrypt', '--with-password=' + pw], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:BAD'], enc, extra_env={'BAD': 'wrong'})
        self.assertEqual(ret, 29)
        ret, _, _ = self.sop_run_bytes(
            ['encrypt', '--with-password=@ENV:EMPTY'], payload, extra_env={'EMPTY': ''})
        self.assertEqual(ret, 31)

        # more than three password candidates: the retry loop continues past
        # the per-execute attempt limit
        env = {'W1': 'w1', 'W2': 'w2', 'W3': 'w3', 'W4': 'w4', 'GOOD': 'password'}
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:W1', '--with-password=@ENV:W2',
             '--with-password=@ENV:W3', '--with-password=@ENV:W4',
             '--with-password=@ENV:GOOD'],
            enc, extra_env=env)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        # session key stashing and reuse
        skout = reg_workfiles('encp', '.sk')[0]
        ret, enc2, err = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, '--session-key-out=' + skout],
            payload)
        self.assertEqual(ret, 0, err)
        sktext = read_file_bytes(skout).decode(CONSOLE_ENCODING)
        self.assertRegex(sktext, r'^\d+:[0-9A-F]+\n$')
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-session-key=@ENV:SK'], enc2,
            extra_env={'SK': sktext.strip().lower() + ' '})
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        ret, _, _ = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, '--session-key-out=' + skout],
            payload)
        self.assertEqual(ret, 59)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-session-key=@ENV:BADSK'], enc2,
            extra_env={'BADSK': '9:ABCD'})
        self.assertEqual(ret, 41)
        # a wrong but well-formed session key is tried before the correct one,
        # and falls back to passwords when no session key works
        wrongsk = '9:' + '00' * 32
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-session-key=@ENV:WRONGSK'], enc2,
            extra_env={'WRONGSK': wrongsk})
        self.assertEqual(ret, 29)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-session-key=@ENV:WRONGSK', '--with-session-key=@ENV:SK'],
            enc2, extra_env={'WRONGSK': wrongsk, 'SK': sktext.strip()})
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-session-key=@ENV:WRONGSK', '--with-password=@ENV:PW'],
            enc2, extra_env={'WRONGSK': wrongsk, 'PW': 'password'})
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        # password plus certificate: the SKESK carries an encrypted session key,
        # and wrong password candidates must not stop the retry loop
        ret, enccertpw, err = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, cert], payload)
        self.assertEqual(ret, 0, err)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:W1', '--with-password=@ENV:W2',
             '--with-password=@ENV:W3', '--with-password=@ENV:W4',
             '--with-password=@ENV:GOOD'],
            enccertpw, extra_env=env)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        # session key stashing for public-key encryption and decryption
        skout2 = reg_workfiles('encp', '.sk2')[0]
        ret, enc3, err = self.sop_run_bytes(
            ['encrypt', '--session-key-out=' + skout2, cert], payload)
        self.assertEqual(ret, 0, err)
        sktext2 = read_file_bytes(skout2).decode(CONSOLE_ENCODING)
        self.assertRegex(sktext2, r'^\d+:[0-9A-F]+\n$')
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-session-key=@ENV:SK2'], enc3,
            extra_env={'SK2': sktext2.strip()})
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        skout3 = reg_workfiles('encp', '.sk3')[0]
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--session-key-out=' + skout3, '--with-key-password=' + pw,
             tsk], enc3)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        self.assertEqual(read_file_bytes(skout3).decode(CONSOLE_ENCODING), sktext2)

        # a locked key in KEYS does not change the error for a SKESK-only message
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:BAD', tsk], enc,
            extra_env={'BAD': 'wrong password'})
        self.assertEqual(ret, 29)

        # missing decrypt inputs and plaintext input
        ret, _, _ = self.sop_run_bytes(['decrypt'], enc)
        self.assertEqual(ret, 19)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-password=' + pw], b'not encrypted')
        self.assertEqual(ret, 41)

    def _encrypted_recipients(self, ciphertext):
        """List the PKESK recipient identifiers of an encrypted message."""
        path = os.path.join(WORKDIR, 'soprecip.pgp')
        with open(path, 'wb') as f:
            f.write(ciphertext)
        ret, out, err = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', path])
        self.assertEqual(ret, 0, err)
        recipients = []
        lines = out.splitlines()
        for i, line in enumerate(lines):
            if line.strip() != 'Public-key encrypted session key packet':
                continue
            for sub in lines[i + 1:i + 8]:
                match = re.match(r'\s+(?:fingerprint|key id): 0x([0-9a-fA-F]+)', sub)
                if match:
                    recipients.append(match.group(1).lower())
                    break
        return recipients

    def test_encrypt_with_key(self):
        alice_tsk = self.write_keyfile('wk.alice.tsk', self.UID1, secret=True)
        bob_tsk = self.write_keyfile('wk.bob.tsk', self.UID2, secret=True)
        bob_cert = self.write_keyfile('wk.bob.cert', self.UID2)
        pw = reg_workfiles('wk', '.pw')[0]
        write_fixture_file(pw)
        payload = b'encrypt to self with --with-key\n'

        # encrypt-to-self with a secret key in a KEYS object; the key is
        # password-protected and unlocked with --with-key-password
        ret, out, err = self.sop_run_bytes(['encrypt', '--with-key=' + alice_tsk], payload)
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        self.assertIn('password-protected', err)
        ret, out, _ = self.sop_run_bytes(
            ['encrypt', '--with-key=' + alice_tsk, '--with-key-password=@ENV:BADPW'],
            payload, extra_env={'BADPW': 'wrong password'})
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        ret, enc, err = self.sop_run_bytes(
            ['encrypt', '--with-key=' + alice_tsk, '--with-key-password=' + pw], payload)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP MESSAGE-----', enc)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, alice_tsk], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        # multiple --with-key objects: decryptable by each secret key
        ret, enc, err = self.sop_run_bytes(
            ['encrypt', '--with-key=' + alice_tsk, '--with-key-password=' + pw,
             '--with-key', bob_tsk], payload)
        self.assertEqual(ret, 0, err)
        for tsk in (alice_tsk, bob_tsk):
            ret, dec, err = self.sop_run_bytes(
                ['decrypt', '--with-key-password=' + pw, tsk], enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)

        # combined with a positional CERTS input and --with-password
        ret, enc, err = self.sop_run_bytes(
            ['encrypt', '--with-key=' + alice_tsk, '--with-key-password=' + pw,
             '--with-password=' + pw, bob_cert], payload)
        self.assertEqual(ret, 0, err)
        for params in (['decrypt', '--with-key-password=' + pw, alice_tsk],
                       ['decrypt', '--with-key-password=' + pw, bob_tsk],
                       ['decrypt', '--with-password=' + pw]):
            ret, dec, err = self.sop_run_bytes(params, enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)

        # --with-key-password is not used as an SKESK password: encrypting to
        # a password and a key only unlocks the key with the key password
        ret, enc2, err = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, '--with-key-password=' + pw,
             '--with-key=' + alice_tsk], payload)
        self.assertEqual(ret, 0, err)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:BADPW'], enc2,
            extra_env={'BADPW': 'wrong password'})
        self.assertEqual(ret, 29)
        ret, dec, err = self.sop_run_bytes(['decrypt', '--with-password=' + pw], enc2)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        # a signing-only KEYS object has no usable encryption key
        ret, sign_only_tsk, err = self.sop_run_bytes(
            ['generate-key', '--signing-only', '--profile=compatibility',
             'Sign Only <withkey-sign@rnp>'])
        self.assertEqual(ret, 0, err)
        sign_only_path = reg_workfiles('wk', '.signonly.tsk')[0]
        with open(sign_only_path, 'wb') as f:
            f.write(sign_only_tsk)
        ret, out, err = self.sop_run_bytes(
            ['encrypt', '--with-key=' + sign_only_path], payload)
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        self.assertIn('no usable encryption key', err)

        # invalid KEYS inputs, public-only certificates and missing files
        empty = reg_workfiles('wk', '.empty')[0]
        with open(empty, 'wb'):
            pass
        ret, out, _ = self.sop_run_bytes(['encrypt', '--with-key=' + empty], payload)
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        badkeys = reg_workfiles('wk', '.bad')[0]
        with open(badkeys, 'w') as f:
            f.write('not openpgp key material')
        ret, out, _ = self.sop_run_bytes(['encrypt', '--with-key=' + badkeys], payload)
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        ret, out, _ = self.sop_run_bytes(['encrypt', '--with-key=' + bob_cert], payload)
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        ret, out, _ = self.sop_run_bytes(
            ['encrypt', '--with-key=' + os.path.join(WORKDIR, 'no-such.tsk')], payload)
        self.assertEqual(ret, 61)
        self.assertEqual(out, b'')

        # --with-key is only accepted by encrypt
        ret, _, _ = self.sop_run(['sign', '--with-key=' + alice_tsk], payload)
        self.assertEqual(ret, 37)

        if not (RNP_CRYPTO_REFRESH and RNP_PERSISTENT_SYMMETRIC_KEYS):
            return
        # Persistent Symmetric Key in a KEYS object: encrypt to the PSK and
        # unlock protected PSK material with --with-key-password
        psk_home = os.path.join(WORKDIR, 'wk.psk.home')
        shutil.rmtree(psk_home, ignore_errors=True)
        os.mkdir(psk_home, 0o700)
        ret, _, err = run_proc(
            RNPK, ['--homedir', psk_home, '--notty', '--password=', '--alg',
                   'Persistent Symmetric', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED + ': ' + err)
        ret, psk_data, err = run_proc(
            RNPK, ['--homedir', psk_home, '--secret', '--export-key'])
        self.assertEqual(ret, 0, err)
        psk_path = reg_workfiles('wk', '.psk.tsk')[0]
        with open(psk_path, 'w') as f:
            f.write(psk_data)
        ret, enc, err = self.sop_run_bytes(['encrypt', '--with-key=' + psk_path], payload)
        self.assertEqual(ret, 0, err)
        ret, dec, err = self.sop_run_bytes(['decrypt', psk_path], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        # combined with --with-password, decryptable by either the PSK or the password
        ret, enc, err = self.sop_run_bytes(
            ['encrypt', '--with-key=' + psk_path, '--with-password=' + pw], payload)
        self.assertEqual(ret, 0, err)
        for params in (['decrypt', psk_path],
                       ['decrypt', '--with-password=' + pw]):
            ret, dec, err = self.sop_run_bytes(params, enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)

        locked_home = os.path.join(WORKDIR, 'wk.lockedpsk.home')
        shutil.rmtree(locked_home, ignore_errors=True)
        os.mkdir(locked_home, 0o700)
        ret, _, err = run_proc(
            RNPK, ['--homedir', locked_home, '--notty', '--password=' + PASSWORD,
                   '--alg', 'Persistent Symmetric', '--generate-key'])
        self.assertEqual(ret, 0, KEY_GEN_FAILED + ': ' + err)
        ret, locked_data, err = run_proc(
            RNPK, ['--homedir', locked_home, '--secret', '--export-key'])
        self.assertEqual(ret, 0, err)
        locked_path = reg_workfiles('wk', '.lockedpsk.tsk')[0]
        with open(locked_path, 'w') as f:
            f.write(locked_data)
        # locked PSK without an unlocking password fails with KEY_IS_PROTECTED
        ret, out, err = self.sop_run_bytes(
            ['encrypt', '--with-key=' + locked_path], payload)
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        self.assertIn('password-protected', err)
        ret, out, _ = self.sop_run_bytes(
            ['encrypt', '--with-key=' + locked_path, '--with-key-password=@ENV:BADPW'],
            payload, extra_env={'BADPW': 'wrong password'})
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        ret, enc, err = self.sop_run_bytes(
            ['encrypt', '--with-key=' + locked_path, '--with-key-password=' + pw],
            payload)
        self.assertEqual(ret, 0, err)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, locked_path], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

    def test_encrypt_certs_partial(self):
        alice_cert = self.write_keyfile('partial.alice.cert', self.UID1)
        alice_tsk = self.write_keyfile('partial.alice.tsk', self.UID1, secret=True)
        pw = reg_workfiles('partial', '.pw')[0]
        write_fixture_file(pw)
        ret, sign_only_tsk, err = self.sop_run_bytes(
            ['generate-key', '--signing-only', '--profile=compatibility',
             'Sign Only <partial-sign@rnp>'])
        self.assertEqual(ret, 0, err)
        ret, sign_only_cert, err = self.sop_run_bytes(['extract-cert'], sign_only_tsk)
        self.assertEqual(ret, 0, err)
        sign_only_path = reg_workfiles('partial', '.signonly.cert')[0]
        with open(sign_only_path, 'wb') as f:
            f.write(sign_only_cert)
        payload = b'partial certificates payload\n'

        # a single CERTS input mixing an encryption-capable and a signing-only
        # certificate succeeds and warns about the skipped certificate
        mixed_path = reg_workfiles('partial', '.mixed.cert')[0]
        with open(mixed_path, 'wb') as f:
            f.write(read_file_bytes(alice_cert) + sign_only_cert)
        ret, enc, err = self.sop_run_bytes(['encrypt', mixed_path], payload)
        self.assertEqual(ret, 0, err)
        self.assertRegex(err, r'certificate [0-9a-fA-F]{40,64} is not encryption-capable')
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, alice_tsk], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        # a signing-only certificate alone fails
        ret, out, err = self.sop_run_bytes(['encrypt', sign_only_path], payload)
        self.assertEqual(ret, 17)
        self.assertEqual(out, b'')
        self.assertIn('not encryption-capable', err)

        # multiple CERTS inputs where one has no usable certificate fail
        ret, out, err = self.sop_run_bytes(
            ['encrypt', alice_cert, sign_only_path], payload)
        self.assertEqual(ret, 17)
        self.assertEqual(out, b'')
        self.assertIn('not encryption-capable', err)

        # secret key material is still rejected as CERTS
        ret, out, _ = self.sop_run_bytes(['encrypt', alice_tsk], payload)
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')

    def test_encrypt_identity_equivalence(self):
        if not RNP_CRYPTO_REFRESH:
            self.skipTest('No crypto-refresh support')
        targets = data_path('rnpsop/equiv_targets.asc')
        david = data_path('rnpsop/equiv_david.asc')
        targets_data = read_file_bytes(targets)
        blocks = re.findall(
            rb'-----BEGIN PGP PUBLIC KEY BLOCK-----.*?'
            rb'-----END PGP PUBLIC KEY BLOCK-----\r?\n', targets_data, re.S)
        self.assertEqual(len(blocks), 2)
        bob_path = reg_workfiles('equiv', '.bob.cert')[0]
        david_path = reg_workfiles('equiv', '.david.cert')[0]
        with open(bob_path, 'wb') as f:
            f.write(blocks[0])
        with open(david_path, 'wb') as f:
            f.write(blocks[1])
        # David Deluxe (the replacement in the Identity Equivalence Set)
        # encrypts with its X25519 subkey; Bob Babbage is deprecated and
        # encrypts with its RSA subkey when outside any set.
        david_enc = '2262e57545e79ac40e75b35c172c4c98d3b1601e350300a3dd371d03caf30a83'
        bob_enc = '7c2faa4df93c37b2'
        payload = b'identity equivalence payload\n'

        # Bob and David together form an Identity Equivalence Set: the
        # ciphertext is encrypted only to the preferred member (David)
        ret, enc, err = self.sop_run_bytes(['encrypt', targets], payload)
        self.assertEqual(ret, 0, err)
        self.assertEqual(self._encrypted_recipients(enc), [david_enc])

        # David alone and Bob alone are encrypted to directly
        ret, enc, err = self.sop_run_bytes(['encrypt', david], payload)
        self.assertEqual(ret, 0, err)
        self.assertEqual(self._encrypted_recipients(enc), [david_enc])
        ret, enc, err = self.sop_run_bytes(['encrypt', bob_path], payload)
        self.assertEqual(ret, 0, err)
        self.assertEqual(self._encrypted_recipients(enc), [bob_enc])

        # the set is detected across separate CERTS inputs, in either order
        for params in (['encrypt', bob_path, david_path],
                       ['encrypt', david_path, bob_path],
                       ['encrypt', targets, david]):
            ret, enc, err = self.sop_run_bytes(params, payload)
            self.assertEqual(ret, 0, err)
            self.assertEqual(self._encrypted_recipients(enc), [david_enc])

        # --for selection and partial-certificate warnings are preserved
        ret, sign_only_tsk, err = self.sop_run_bytes(
            ['generate-key', '--signing-only', '--profile=compatibility',
             'Sign Only <equiv-sign@rnp>'])
        self.assertEqual(ret, 0, err)
        ret, sign_only_cert, err = self.sop_run_bytes(['extract-cert'], sign_only_tsk)
        self.assertEqual(ret, 0, err)
        mixed_path = reg_workfiles('equiv', '.mixed.cert')[0]
        with open(mixed_path, 'wb') as f:
            f.write(targets_data + sign_only_cert)
        for mode in ('any', 'storage', 'communications'):
            ret, enc, err = self.sop_run_bytes(
                ['encrypt', '--for=' + mode, mixed_path], payload)
            self.assertEqual(ret, 0, err)
            self.assertIn('not encryption-capable', err)
            self.assertEqual(self._encrypted_recipients(enc), [david_enc])

    def test_decrypt_verification_errors(self):
        cert = self.write_keyfile('encv.alice.cert', self.UID1)
        pw = reg_workfiles('encv', '.pw')[0]
        write_fixture_file(pw)
        tsk = self.write_keyfile('encv.alice.tsk', self.UID1, secret=True)
        payload = b'decrypt error handling\n'
        ret, enc, err = self.sop_run_bytes(
            ['encrypt', '--sign-with=' + tsk, '--with-key-password=' + pw, cert],
            payload)
        self.assertEqual(ret, 0, err)

        # incomplete verification instructions
        vout = reg_workfiles('encv', '.ver')[0]
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verifications-out=' + vout, tsk],
            enc)
        self.assertEqual(ret, 23)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verify-with=' + cert, tsk], enc)
        self.assertEqual(ret, 23)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verify-not-before=2000-01-01Z',
             tsk], enc)
        self.assertEqual(ret, 23)
        # historic option name still works and warns
        vout_old = reg_workfiles('encv', '.verold')[0]
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=' + pw, '--verify-out=' + vout_old,
             '--verify-with=' + cert, tsk], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        self.assertIn('deprecated', err)
        self.assertNotEqual(len(read_file_bytes(vout_old)), 0)

        # locked decryption key errors
        ret, enc_locked, err = self.sop_run_bytes(['encrypt', cert], payload)
        self.assertEqual(ret, 0, err)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-key-password=@ENV:WRONG', tsk], enc_locked,
            extra_env={'WRONG': 'not-the-password'})
        self.assertEqual(ret, 67)
        # --with-password must not unlock a KEYS secret key
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:GOOD', tsk], enc_locked,
            extra_env={'GOOD': 'password'})
        self.assertEqual(ret, 67)
        ret, dec, err = self.sop_run_bytes(
            ['decrypt', '--with-key-password=@ENV:GOOD', tsk], enc_locked,
            extra_env={'GOOD': 'password'})
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)

        # a locked key that does not match the message recipient does not turn
        # a wrong password into KEY_IS_PROTECTED
        bob_tsk = self.write_keyfile('encv.bob.tsk', self.UID2, secret=True)
        ret, enc_pw, err = self.sop_run_bytes(
            ['encrypt', '--with-password=' + pw, cert], payload)
        self.assertEqual(ret, 0, err)
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:BAD', bob_tsk], enc_pw,
            extra_env={'BAD': 'wrong password'})
        self.assertEqual(ret, 29)

        # tampered binary ciphertext cannot be decrypted
        ret, encbin, err = self.sop_run_bytes(
            ['encrypt', '--no-armor', cert], payload)
        self.assertEqual(ret, 0, err)
        tampered = bytearray(encbin)
        tampered[len(tampered) // 2] ^= 0x01
        ret, _, _ = self.sop_run_bytes(
            ['decrypt', '--with-key-password=@ENV:GOOD', tsk], bytes(tampered),
            extra_env={'GOOD': 'password'})
        self.assertEqual(ret, 29)

    def test_verify_detached(self):
        src, sig, cert = reg_workfiles('msg', '.txt', '.txt.sig', '.cert')
        random_text(src, 1000)
        with open(cert, 'w+') as f:
            f.write(self.export_cert(self.UID1))
        data = read_file_bytes(src)
        for sign_opts, sig_ext in [({'armor': True}, ''), ({}, '.bin')]:
            sigf = sig + sig_ext
            self.sign_file(src, sigf, self.UID1, detached=True, **sign_opts)
            ret, out, err = self.sop_run(['verify', sigf, cert, '--'], data)
            self.assertEqual(ret, 0)
            lines = self.sop_verify_lines(out)
            self.assertEqual(len(lines), 1)
            # the cert which signed the message must be listed in "signers"
            self.assertIn(json.dumps(cert), lines[0])
            self.assertIn('mode:binary', lines[0])
            # tampered data must not verify
            tampered = src + '.tampered'
            with open(tampered, 'w+') as f:
                f.write(file_text(src) + 'x')
            ret, out, err = self.sop_run(['verify', sigf, cert],
                                         read_file_bytes(tampered))
            self.assertEqual(ret, 3)
            self.assertEqual(out, '')
            self.assertIn('No valid signatures found', err)

    def test_verify_inline(self):
        src, msg, cert, verifs = reg_workfiles('inline', '.txt', '.asc', '.cert', '.verifs')
        msgbin, msgcsf = msg + '.bin', msg + '.csf'
        reg_workfiles('inline', '.asc.bin', '.asc.csf')
        content = 'This is the inline-signed message.\nLine two.\n'
        with open(src, 'w+') as f:
            f.write(content)
        with open(cert, 'w+') as f:
            f.write(self.export_cert(self.UID1))
        self.sign_file(src, msg, self.UID1, armor=True)
        self.sign_file(src, msgbin, self.UID1)
        self.sign_file(src, msgcsf, self.UID1, cleartext=True)
        for signed in [msg, msgcsf]:
            ret, out, err = self.sop_run(['inline-verify', '--', cert],
                                         read_file_bytes(signed))
            self.assertEqual(ret, 0)
            self.assertEqual(out.replace('\r\n', '\n'), content)
        # verifications-out
        ret, out, err = self.sop_run(
            ['inline-verify', '--verifications-out=' + verifs, '--', cert],
            read_file_bytes(msg))
        self.assertEqual(ret, 0)
        lines = self.sop_verify_lines(file_text(verifs))
        self.assertEqual(len(lines), 1)
        # output to an existing file must fail
        ret, out, err = self.sop_run(
            ['inline-verify', '--verifications-out=' + verifs, '--', cert],
            read_file_bytes(msg))
        self.assertEqual(ret, 59)
        # unsigned input is not an INLINESIGNED message
        ret, out, err = self.sop_run(['inline-verify', '--', cert], content.encode())
        self.assertEqual(ret, 41)
        self.assertEqual(out, '')

    def test_validate_userid(self):
        bob = data_path('rnpsop/bob_authority.asc')
        carol = data_path('rnpsop/carol_authority.asc')
        alice = data_path('rnpsop/alice_certified.asc')
        alice_data = read_file_bytes(alice)
        bob_data = read_file_bytes(bob)
        uid = 'Alice Lovelace <alice@openpgp.example>'

        # valid authority certification
        ret, out, err = self.sop_run(['validate-userid', '--', uid, bob], alice_data)
        self.assertEqual(ret, 0, err)
        self.assertEqual(out, '')
        # any one of the authorities is enough
        ret, out, err = self.sop_run(['validate-userid', '--', uid, bob, carol],
                                     alice_data)
        self.assertEqual(ret, 0, err)
        # second certified User ID, with comment
        uid2 = 'Alice Work (team) <alice@work.example>'
        ret, out, err = self.sop_run(['validate-userid', '--', uid2, bob], alice_data)
        self.assertEqual(ret, 0, err)
        # non-conventional certified User ID matches literally
        ret, out, err = self.sop_run(
            ['validate-userid', '--', 'Alice NonConventional', bob], alice_data)
        self.assertEqual(ret, 0, err)
        # --addr-spec-only extracts the e-mail address part
        ret, out, err = self.sop_run(
            ['validate-userid', '--addr-spec-only', '--', 'alice@work.example', bob],
            alice_data)
        self.assertEqual(ret, 0, err)
        # non-conventional User ID does not match with --addr-spec-only
        ret, out, err = self.sop_run(
            ['validate-userid', '--addr-spec-only', '--', 'Alice NonConventional', bob],
            alice_data)
        self.assertEqual(ret, 107)
        # --validate-at before certification creation time fails
        ret, out, err = self.sop_run(
            ['validate-userid', '--validate-at=2025-01-01T00:00:00Z', '--', uid, bob],
            alice_data)
        self.assertEqual(ret, 107)
        # --validate-at at the creation time succeeds
        ret, out, err = self.sop_run(
            ['validate-userid', '--validate-at=2026-01-01T00:00:00Z', '--', uid, bob],
            alice_data)
        self.assertEqual(ret, 0, err)
        # uncertified User ID fails with CERT_USERID_NO_MATCH
        ret, out, err = self.sop_run(
            ['validate-userid', '--', 'Unbound Alice <unbound@openpgp.example>', bob],
            alice_data)
        self.assertEqual(ret, 107)
        # wrong authority fails
        ret, out, err = self.sop_run(['validate-userid', '--', uid, carol], alice_data)
        self.assertEqual(ret, 107)
        # every certificate on standard input has to match
        ret, out, err = self.sop_run(['validate-userid', '--', uid, bob],
                                     alice_data + bob_data)
        self.assertEqual(ret, 107)
        # invalid input data
        ret, out, err = self.sop_run(['validate-userid', '--', uid, bob], b'hello')
        self.assertEqual(ret, 41)
        sec = read_file_bytes(data_path('test_stream_key_load/ecc-25519-sec.asc'))
        ret, out, err = self.sop_run(['validate-userid', '--', uid, bob], sec)
        self.assertEqual(ret, 41)
        # --validate-at as a separate argument value
        ret, out, err = self.sop_run(
            ['validate-userid', '--validate-at', '2026-01-01T00:00:00Z', '--', uid, bob],
            alice_data)
        self.assertEqual(ret, 0, err)
        # expiring authority: valid before expiry, rejected after expiry
        exp_uid = 'Alice Expiring <alice.expiring@openpgp.example>'
        bob_exp = data_path('rnpsop/bob_expiring.asc')
        alice_exp = read_file_bytes(data_path('rnpsop/alice_expiring.asc'))
        ret, out, err = self.sop_run(
            ['validate-userid', '--validate-at=2026-06-01T00:00:00Z', '--', exp_uid, bob_exp],
            alice_exp)
        self.assertEqual(ret, 0, err)
        ret, out, err = self.sop_run(
            ['validate-userid', '--validate-at=2027-06-01T00:00:00Z', '--', exp_uid, bob_exp],
            alice_exp)
        self.assertEqual(ret, 107)
        # argument and option errors
        ret, out, err = self.sop_run(['validate-userid'], alice_data)
        self.assertEqual(ret, 19)
        ret, out, err = self.sop_run(['validate-userid', '--', uid], alice_data)
        self.assertEqual(ret, 19)
        ret, out, err = self.sop_run(['validate-userid', '--bogus', uid, bob], alice_data)
        self.assertEqual(ret, 37)
        ret, out, err = self.sop_run(
            ['validate-userid', '--validate-at=bogus', '--', uid, bob], alice_data)
        self.assertEqual(ret, 41)
        ret, out, err = self.sop_run(
            ['validate-userid', '--validate-at=-', '--', uid, bob], alice_data)
        self.assertEqual(ret, 41)
        ret, out, err = self.sop_run(['validate-userid', '--validate-at'], alice_data)
        self.assertEqual(ret, 19)
        ret, out, err = self.sop_run(
            ['validate-userid', '--', uid, os.path.join(WORKDIR, 'no-such-cert.asc')],
            alice_data)
        self.assertEqual(ret, 61)

    def test_validate_userid_equivalence(self):
        if not RNP_CRYPTO_REFRESH:
            self.skipTest('No crypto-refresh support')
        auth = data_path('rnpsop/equiv_authority.asc')
        targets = data_path('rnpsop/equiv_targets.asc')
        david = data_path('rnpsop/equiv_david.asc')
        uid = 'Bob Babbage <bob@openpgp.example>'
        at = '--validate-at=2027-01-01T00:00:00Z'
        # one member of the Identity Equivalence Set carries the certification
        ret, out, err = self.sop_run(
            ['validate-userid', at, '--', uid, auth], read_file_bytes(targets))
        self.assertEqual(ret, 0, err)
        self.assertEqual(out, '')
        # the equivalent certificate alone has no matching User ID
        ret, out, err = self.sop_run(
            ['validate-userid', at, '--', uid, auth], read_file_bytes(david))
        self.assertEqual(ret, 107)

    def test_verify_no_signature(self):
        src, sig, cert, cert2 = reg_workfiles('nover', '.txt', '.sig', '.cert', '.cert2')
        random_text(src, 1000)
        with open(cert, 'w+') as f:
            f.write(self.export_cert(self.UID1))
        with open(cert2, 'w+') as f:
            f.write(self.export_cert(self.UID2))
        self.sign_file(src, sig, self.UID1, detached=True, armor=True)
        data = read_file_bytes(src)
        # signature from an unknown signer
        ret, out, err = self.sop_run(['verify', sig, cert2], data)
        self.assertEqual(ret, 3)
        self.assertEqual(out, '')
        # missing certs argument
        ret, _, err = self.sop_run(['verify', sig], data)
        self.assertEqual(ret, 19)
        # malformed signature
        badsig = reg_workfiles('nover', '.badsig')[0]
        with open(badsig, 'w+') as f:
            f.write('this is not an OpenPGP signature')
        ret, out, err = self.sop_run(['verify', badsig, cert], data)
        self.assertEqual(ret, 41)
        # certs where signatures are expected
        ret, _, err = self.sop_run(['verify', cert, cert], data)
        self.assertEqual(ret, 41)
        # keys where certs are expected
        tsk = self.write_keyfile('nover.tsk', self.UID1, secret=True)
        ret, _, err = self.sop_run(['verify', sig, tsk], data)
        self.assertEqual(ret, 41)
        # missing input file
        ret, _, err = self.sop_run(['verify', sig + '.nonexistent', cert], data)
        self.assertEqual(ret, 61)

    def test_verify_time_window(self):
        src, sig, cert = reg_workfiles('timewin', '.txt', '.sig', '.cert')
        random_text(src, 100)
        with open(cert, 'w+') as f:
            f.write(self.export_cert(self.UID1))
        self.sign_file(src, sig, self.UID1, detached=True, armor=True)
        data = read_file_bytes(src)
        for extra, expected in [
                (['--not-before', '20000101T000000Z'], 0),
                (['--not-before=2000-01-01T00:00:00Z'], 0),
                (['--not-before=-'], 0),
                (['--not-after=-'], 0),
                (['--not-after=now'], 0),
                (['--not-before', '20500101T000000Z'], 3),
                (['--not-after=20000101T000000Z'], 3),
                (['--not-before=20000101T000000Z', '--not-after=20500101T000000Z'], 0),
                (['--not-before=20500101T000000Z', '--not-after=20600101T000000Z'], 3),
                (['--not-before=bogusdate'], 41),
                (['--not-after=bogusdate'], 41)]:
            ret, out, err = self.sop_run(['verify'] + extra + [sig, cert], data)
            self.assertEqual(ret, expected, 'options: ' + str(extra) + ' err: ' + err)

    def test_verify_multiple_signers(self):
        src, sig2, ring = reg_workfiles('multisig', '.txt', '.sig', '.ring')
        cert1 = self.write_keyfile('multisig.cert1', self.UID1)
        cert2 = self.write_keyfile('multisig.cert2', self.UID2)
        random_text(src, 1000)
        with open(ring, 'w+') as f:
            f.write(self.export_cert(self.UID1) + self.export_cert(self.UID2))
        pipe = pswd_pipe('\n'.join([PASSWORD] * 2))
        params = ['--homedir', RNPDIR, '--pass-fd', str(pipe), '--sign', '--detach',
                  '--userid', escape_regex(self.UID1), '--userid', escape_regex(self.UID2),
                  src, '--output', sig2]
        ret, _, err = run_proc(RNP, params)
        os.close(pipe)
        if ret != 0:
            raise_err('rnp signing failed', err)
        data = read_file_bytes(src)
        # both signatures against the combined keyring
        ret, out, err = self.sop_run(['verify', sig2, ring], data)
        self.assertEqual(ret, 0)
        lines = self.sop_verify_lines(out)
        self.assertEqual(len(lines), 2)
        # single cert verifies one signature only
        ret, out, err = self.sop_run(['verify', sig2, cert1], data)
        self.assertEqual(ret, 0)
        lines = self.sop_verify_lines(out)
        self.assertEqual(len(lines), 1)
        self.assertIn(json.dumps(cert1), lines[0])
        self.assertNotIn(json.dumps(cert2), lines[0])
        # both certificates as separate CERTS arguments
        ret, out, err = self.sop_run(['verify', sig2, cert1, cert2], data)
        self.assertEqual(ret, 0)
        self.assertEqual(len(self.sop_verify_lines(out)), 2)

    def test_extract_cert(self):
        tsk1, tsk2, cert = reg_workfiles('extract', '.tsk1', '.tsk2', '.cert')
        with open(tsk1, 'w+') as f:
            f.write(self.export_cert(self.UID1, secret=True))
        self.assertIn('PRIVATE KEY BLOCK', file_text(tsk1))
        ret, out, err = self.sop_run(['extract-cert', tsk1])
        self.assertEqual(ret, 0)
        self.assertIn('PUBLIC KEY BLOCK', out)
        self.assertNotIn('PRIVATE KEY BLOCK', out)
        with open(cert, 'w+') as f:
            f.write(out)
        # the extracted certificate can be used for verification
        src, sig = reg_workfiles('extract', '.txt', '.sig')
        random_text(src, 100)
        self.sign_file(src, sig, self.UID1, detached=True, armor=True)
        ret, out, err = self.sop_run(['verify', sig, cert], read_file_bytes(src))
        self.assertEqual(ret, 0)
        # multiple keys, positional arguments
        with open(tsk2, 'w+') as f:
            f.write(self.export_cert(self.UID2, secret=True))
        ret, out, err = self.sop_run(['extract-cert', tsk1, tsk2])
        self.assertEqual(ret, 0)
        self.assertEqual(out.count('BEGIN PGP PUBLIC KEY BLOCK'), 2)
        # multiple keys via standard input
        with open(tsk1) as f1, open(tsk2) as f2:
            keys = f1.read() + f2.read()
        ret, out, err = self.sop_run(['extract-cert'], keys)
        self.assertEqual(ret, 0)
        self.assertEqual(out.count('BEGIN PGP PUBLIC KEY BLOCK'), 2)
        # certificates are not key material
        ret, _, err = self.sop_run(['extract-cert', cert])
        self.assertNotEqual(ret, 0)
        # missing input file
        ret, _, err = self.sop_run(['extract-cert', tsk1 + '.nonexistent'])
        self.assertEqual(ret, 61)
        # --confirm-key-password requires all secret key material to be locked
        ret, tsk1_data, err = self.sop_run_bytes(
            ['generate-key', 'Extract Confirm <extract@rnp>'])
        self.assertEqual(ret, 0, err)
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:CERT_PW'], tsk1_data,
            extra_env={'CERT_PW': 'extractpass'})
        self.assertEqual(ret, 68)
        self.assertEqual(out, b'')
        self.assertIn('not password-protected', err)
        # lock the key and check the confirmation paths
        ret, locked, err = self.sop_run_bytes(
            ['change-key-password', '--new-key-password=@ENV:CERT_PW'], tsk1_data,
            extra_env={'CERT_PW': 'extractpass'})
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', locked)
        # without the option a locked key produces the certificate and a warning
        ret, out, err = self.sop_run_bytes(['extract-cert'], locked)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PUBLIC KEY BLOCK-----', out)
        self.assertNotIn(b'PRIVATE KEY BLOCK', out)
        self.assertIn('not verified with a password', err)
        # wrong password is rejected with nothing on standard output
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:CERT_PW'], locked,
            extra_env={'CERT_PW': 'wrong'})
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        # matching password confirms the key; trailing whitespace is trimmed
        for password in ['extractpass', 'extractpass\n']:
            ret, out, err = self.sop_run_bytes(
                ['extract-cert', '--confirm-key-password=@ENV:CERT_PW'], locked,
                extra_env={'CERT_PW': password})
            self.assertEqual(ret, 0, err)
            self.assertIn(b'-----BEGIN PGP PUBLIC KEY BLOCK-----', out)
            self.assertNotIn(b'PRIVATE KEY BLOCK', out)
        # multiple passwords are tried in order
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:BAD',
             '--confirm-key-password=@ENV:CERT_PW'], locked,
            extra_env={'BAD': 'wrong', 'CERT_PW': 'extractpass'})
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PUBLIC KEY BLOCK-----', out)
        # one unlocked key in the input makes confirmation fail
        ret, other_tsk, err = self.sop_run_bytes(
            ['generate-key', 'Extract Other <other@rnp>'])
        self.assertEqual(ret, 0, err)
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:CERT_PW'], locked + other_tsk,
            extra_env={'CERT_PW': 'extractpass'})
        self.assertEqual(ret, 68)
        self.assertEqual(out, b'')

    def test_extract_cert_persistent_symmetric(self):
        if not (RNP_CRYPTO_REFRESH and RNP_PERSISTENT_SYMMETRIC_KEYS):
            self.skipTest('No persistent symmetric keys support')
        psk_path = data_path('rnpsop/psk_draft_a1.asc')
        psk = read_file_bytes(psk_path)
        # empty and all-PSK KEYS inputs fail with BAD_DATA and emit nothing
        ret, out, err = self.sop_run_bytes(['extract-cert'], b'')
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        ret, out, err = self.sop_run_bytes(['extract-cert'], psk)
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        ret, out, err = self.sop_run_bytes(['extract-cert', psk_path])
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        # mixed inputs emit a certificate only for the asymmetric key
        ret, tsk, err = self.sop_run_bytes(
            ['generate-key', 'Extract Async <extract.async@rnp>'])
        self.assertEqual(ret, 0, err)
        for data in [psk + tsk, tsk + psk]:
            ret, out, err = self.sop_run_bytes(['extract-cert'], data)
            self.assertEqual(ret, 0, err)
            self.assertEqual(out.count(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'), 1)
            self.assertNotIn(b'PRIVATE KEY BLOCK', out)
        # --confirm-key-password checks the PSK packet as well: an unlocked PSK
        # fails with KEY_IS_NOT_PROTECTED even when the other key is confirmed
        ret, locked_tsk, err = self.sop_run_bytes(
            ['change-key-password', '--new-key-password=@ENV:PSK_PW'], tsk,
            extra_env={'PSK_PW': 'pskpass'})
        self.assertEqual(ret, 0, err)
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:PSK_PW'], psk + locked_tsk,
            extra_env={'PSK_PW': 'pskpass'})
        self.assertEqual(ret, 68)
        self.assertEqual(out, b'')
        # lock the PSK with AEAD protection as well
        ret, locked_psk, err = self.sop_run_bytes(
            ['change-key-password', '--new-key-password=@ENV:PSK_PW'], psk,
            extra_env={'PSK_PW': 'pskpass'})
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', locked_psk)
        # all-PSK locked input fails BAD_DATA once the password is confirmed
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:PSK_PW'], locked_psk,
            extra_env={'PSK_PW': 'pskpass'})
        self.assertEqual(ret, 41)
        self.assertEqual(out, b'')
        # wrong password for the locked PSK fails KEY_IS_PROTECTED
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:PSK_PW'], locked_psk,
            extra_env={'PSK_PW': 'wrong'})
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        # locked PSK and asymmetric key: confirmed output contains only the
        # asymmetric certificate; a wrong password fails with nothing emitted
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:PSK_PW'],
            locked_psk + locked_tsk, extra_env={'PSK_PW': 'pskpass'})
        self.assertEqual(ret, 0, err)
        self.assertEqual(out.count(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'), 1)
        self.assertNotIn(b'PRIVATE KEY BLOCK', out)
        ret, out, err = self.sop_run_bytes(
            ['extract-cert', '--confirm-key-password=@ENV:PSK_PW'],
            locked_psk + locked_tsk, extra_env={'PSK_PW': 'wrong'})
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        # without confirmation the locked PSK is skipped and the asymmetric key
        # certificate is still emitted with the locked-key warning
        ret, out, err = self.sop_run_bytes(['extract-cert'], locked_psk + locked_tsk)
        self.assertEqual(ret, 0, err)
        self.assertEqual(out.count(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'), 1)
        self.assertIn('not verified with a password', err)
        # public keys are not secret key material; PSK-only is still BAD_DATA
        ret, out, err = self.sop_run_bytes(
            ['extract-cert'], locked_psk + read_file_bytes(self.write_keyfile(
                'ext.psk.cert', self.UID1)))
        self.assertEqual(ret, 41)

    def test_decrypt_non_ciphertext(self):
        tsk = self.write_keyfile('decnoncts.tsk', self.UID1, secret=True)
        pw = reg_workfiles('decnoncts', '.pw')[0]
        write_fixture_file(pw)
        src, sig, inline_bin, inline_arm, inline_csf = reg_workfiles(
            'decnoncts', '.txt', '.sig', '.bin', '.asc', '.csf')
        random_text(src, 100)
        self.sign_file(src, sig, self.UID1, detached=True, armor=True)
        self.sign_file(src, inline_bin, self.UID1)
        self.sign_file(src, inline_arm, self.UID1, armor=True)
        self.sign_file(src, inline_csf, self.UID1, cleartext=True)
        # unencrypted inline-signed messages are not CIPHERTEXT: BAD_DATA,
        # nothing on standard output, with --with-password alone and with keys
        for path in [inline_bin, inline_arm, inline_csf]:
            msg = read_file_bytes(path)
            for params in [['decrypt', '--with-password=' + pw],
                           ['decrypt', '--with-password=' + pw, tsk]]:
                ret, out, err = self.sop_run_bytes(params, msg)
                self.assertEqual(ret, 41, err)
                self.assertEqual(out, b'')
        # plaintext and detached-signature inputs are not CIPHERTEXT either
        for blob in [b'plain text input\n', read_file_bytes(sig)]:
            ret, out, err = self.sop_run_bytes(
                ['decrypt', '--with-password=' + pw], blob)
            self.assertEqual(ret, 41, err)
            self.assertEqual(out, b'')
        # genuine decryption failures keep CANNOT_DECRYPT
        ret, enc, err = self.sop_run_bytes(['encrypt', '--with-password=' + pw],
                                           b'ciphertext payload\n')
        self.assertEqual(ret, 0, err)
        ret, out, err = self.sop_run_bytes(
            ['decrypt', '--with-password=@ENV:BAD'], enc, extra_env={'BAD': 'wrong'})
        self.assertEqual(ret, 29, err)
        self.assertEqual(out, b'')

    def test_update_key_capabilities(self):
        tsk_data = read_file_bytes(data_path('rnpsop/weakprefs.tsk'))
        ret, updated, err = self.sop_run_bytes(['update-key'], tsk_data)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', updated)
        upd_path = os.path.join(WORKDIR, 'upd.caps.tsk')
        with open(upd_path, 'wb') as f:
            f.write(updated)
        ret, dump, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', upd_path])
        self.assertEqual(ret, 0)
        # weak preferred hashes and ciphers are gone, strong ones remain
        self.assertNotIn('MD5', dump)
        self.assertNotIn('SHA1', dump)
        self.assertNotIn('RIPEMD160', dump)
        self.assertNotIn('CAST5', dump)
        self.assertIn('preferred hash algorithms: SHA256, SHA512', dump)
        self.assertIn('preferred symmetric algorithms: AES-256, AES-128', dump)
        # deprecated Features flags (AEAD, v5 keys) are removed, MDC remains
        features = [line for line in dump.splitlines() if 'features:' in line]
        self.assertTrue(features)
        for line in features:
            self.assertIn('mdc', line)
            self.assertNotIn('aead', line)
            self.assertNotIn('v5 keys', line)
        # a second run is stable
        ret, updated2, err = self.sop_run_bytes(['update-key'], updated)
        self.assertEqual(ret, 0, err)
        self.assertEqual(updated, updated2)
        # the updated TSK still signs, verifies, encrypts and decrypts
        ret, cert, err = self.sop_run(['extract-cert', upd_path])
        self.assertEqual(ret, 0, err)
        cert_path = os.path.join(WORKDIR, 'upd.caps.cert')
        with open(cert_path, 'w') as f:
            f.write(cert)
        payload = b'update-key capability test\n'
        ret, sig, err = self.sop_run_bytes(['sign', upd_path], payload)
        self.assertEqual(ret, 0, err)
        sig_path = os.path.join(WORKDIR, 'upd.caps.sig')
        with open(sig_path, 'wb') as f:
            f.write(sig)
        ret, _, verr = self.sop_run(['verify', sig_path, cert_path], payload)
        self.assertEqual(ret, 0, verr)
        ret, enc, err = self.sop_run_bytes(['encrypt', cert_path], payload)
        self.assertEqual(ret, 0, err)
        ret, dec, err = self.sop_run_bytes(['decrypt', upd_path], enc)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dec, payload)
        # a password-protected TSK is refreshed once unlocked; without the
        # password update-key reports KEY_IS_PROTECTED
        ret, locked, err = self.sop_run_bytes(
            ['change-key-password', '--new-key-password=@ENV:PW'], tsk_data,
            extra_env={'PW': PASSWORD})
        self.assertEqual(ret, 0, err)
        ret, out, err = self.sop_run_bytes(['update-key'], locked)
        self.assertEqual(ret, 67)
        self.assertEqual(out, b'')
        ret, locked_upd, err = self.sop_run_bytes(
            ['update-key', '--with-key-password=@ENV:PW'], locked,
            extra_env={'PW': PASSWORD})
        self.assertEqual(ret, 0, err)
        locked_path = os.path.join(WORKDIR, 'upd.caps.locked.tsk')
        with open(locked_path, 'wb') as f:
            f.write(locked_upd)
        ret, dump, _ = run_proc(RNP, ['--homedir', RNPDIR, '--list-packets', locked_path])
        self.assertEqual(ret, 0)
        self.assertNotIn('MD5', dump)
        self.assertNotIn('SHA1', dump)
        self.assertNotIn('CAST5', dump)
        ret, _, serr = self.sop_run(
            ['sign', '--with-key-password=@ENV:PW', locked_path], payload,
            extra_env={'PW': PASSWORD})
        self.assertEqual(ret, 0, serr)

    def test_verify_strong_algorithms(self):
        for name in ['weak_rsa1024', 'hist_sha1']:
            cert = data_path('rnpsop/%s.cert' % name)
            sig = data_path('rnpsop/%s.sig' % name)
            msg = read_file_bytes(data_path('rnpsop/%s.msg' % name))
            # detached verify rejects weak hash and weak key signatures
            ret, out, err = self.sop_run(['verify', sig, cert], msg)
            self.assertEqual(ret, 3, err)
            self.assertEqual(out, '')
            # inline-verify rejects the same signatures
            inline = read_file_bytes(data_path('rnpsop/%s.inline.asc' % name))
            ret, out, err = self.sop_run(['inline-verify', cert], inline)
            self.assertEqual(ret, 3, err)
            self.assertEqual(out, '')
            # decrypt --verify-with emits an empty VERIFICATIONS file
            enc = read_file_bytes(data_path('rnpsop/%s.enc.asc' % name))
            tsk = data_path('rnpsop/%s.tsk' % name)
            vout = reg_workfiles('strong_' + name, '.ver')[0]
            ret, dec, err = self.sop_run_bytes(
                ['decrypt', '--verifications-out=' + vout, '--verify-with=' + cert,
                 tsk], enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, msg)
            self.assertEqual(read_file_bytes(vout), b'')
        # strong signatures still verify
        src, sig, cert = reg_workfiles('strongok', '.txt', '.sig', '.cert')
        random_text(src, 100)
        self.sign_file(src, sig, self.UID1, detached=True, armor=True)
        with open(cert, 'w+') as f:
            f.write(self.export_cert(self.UID1))
        ret, out, err = self.sop_run(['verify', sig, cert], read_file_bytes(src))
        self.assertEqual(ret, 0, err)
        self.assertEqual(len(self.sop_verify_lines(out)), 1)

    def test_armor_packet_sequences(self):
        # a lone Literal Data packet is not any defined SOP stream
        literal = bytes([0xCB, 0x0B, ord('b'), 0, 0, 0, 0, 0]) + b'hello'
        for cmd in ['armor', 'dearmor']:
            ret, out, err = self.sop_run_bytes([cmd], literal)
            self.assertEqual(ret, 41, err)
            self.assertEqual(out, b'')
        # a Signature followed by a Literal Data packet is INLINESIGNED and
        # must be armored with the MESSAGE label
        src, sig = reg_workfiles('seq', '.txt', '.sig')
        random_text(src, 100)
        self.sign_file(src, sig, self.UID1, detached=True)
        sig_bin = read_file_bytes(sig)
        stream = sig_bin + literal
        ret, armored, err = self.sop_run_bytes(['armor'], stream)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP MESSAGE-----', armored)
        self.assertNotIn(b'-----BEGIN PGP SIGNATURE-----', armored)
        # dearmor round-trips the binary sequence
        ret, dearmored, err = self.sop_run_bytes(['dearmor'], armored)
        self.assertEqual(ret, 0, err)
        self.assertEqual(dearmored, stream)
        # armor is idempotent on the armored form
        ret, armored2, err = self.sop_run_bytes(['armor'], armored)
        self.assertEqual(ret, 0, err)
        self.assertEqual(armored2, armored)
        # a signature-only stream keeps the SIGNATURE label
        ret, sig_arm, err = self.sop_run_bytes(['armor'], sig_bin)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP SIGNATURE-----', sig_arm)
        # KEYS keeps the PRIVATE KEY label
        tsk = self.write_keyfile('seq.tsk', self.UID1, secret=True)
        ret, tsk_bin, err = self.sop_run_bytes(['dearmor'], read_file_bytes(tsk))
        self.assertEqual(ret, 0, err)
        ret, tsk_arm, err = self.sop_run_bytes(['armor'], tsk_bin)
        self.assertEqual(ret, 0, err)
        self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', tsk_arm)

    def test_default_profile_roundtrip(self):
        # default generate-key output must be usable by default encrypt/decrypt
        # (draft section 5.2.1 and Appendix C)
        ret, tsk, err = self.sop_run_bytes(
            ['generate-key', 'Default Roundtrip <default@rnp>'])
        self.assertEqual(ret, 0, err)
        tsk_path = os.path.join(WORKDIR, 'default.roundtrip.tsk')
        with open(tsk_path, 'wb') as f:
            f.write(tsk)
        ret, cert, err = self.sop_run(['extract-cert', tsk_path])
        self.assertEqual(ret, 0, err)
        cert_path = os.path.join(WORKDIR, 'default.roundtrip.cert')
        with open(cert_path, 'w') as f:
            f.write(cert)
        payload = b'default profile roundtrip\n'
        for extra in [[], ['--profile=default']]:
            ret, enc, err = self.sop_run_bytes(['encrypt'] + extra + [cert_path], payload)
            self.assertEqual(ret, 0, err)
            ret, dec, err = self.sop_run_bytes(['decrypt', tsk_path], enc)
            self.assertEqual(ret, 0, err)
            self.assertEqual(dec, payload)
        ret, sig, err = self.sop_run_bytes(['sign', tsk_path], payload)
        self.assertEqual(ret, 0, err)
        sig_path = os.path.join(WORKDIR, 'default.roundtrip.sig')
        with open(sig_path, 'wb') as f:
            f.write(sig)
        ret, _, verr = self.sop_run(['verify', sig_path, cert_path], payload)
        self.assertEqual(ret, 0, verr)

    def test_generate_key_no_userids(self):
        pk_algs = rnp_pk_alg_names()
        have9580 = (RNP_CRYPTO_REFRESH and ('ED448' in pk_algs) and ('X448' in pk_algs))
        have9980 = (have9580 and RNP_PQC and ('ML-DSA-65+ED25519' in pk_algs) and
                    ('ML-KEM-768+X25519' in pk_algs))
        have_compat = (RNP_CRYPTO_REFRESH and RNP_PQC and
                       ('ML-KEM-768+X25519' in pk_algs))
        profiles = [[], ['--profile=rfc4880'], ['--profile=compatibility']]
        if have9580:
            profiles.append(['--profile=rfc9580'])
        if have9980:
            profiles.append(['--profile=rfc9980'])
        if have_compat:
            profiles.append(['--profile=draft-dkg-openpgp-compat-2026-02'])
        for idx, extra in enumerate(profiles):
            ret, tsk, err = self.sop_run_bytes(['generate-key'] + extra)
            self.assertEqual(ret, 0, err)
            self.assertIn(b'-----BEGIN PGP PRIVATE KEY BLOCK-----', tsk)
            tsk_path = os.path.join(WORKDIR, 'nouser%d.tsk' % idx)
            with open(tsk_path, 'wb') as f:
                f.write(tsk)
            if extra and extra[0] in ('--profile=rfc9580', '--profile=rfc9980'):
                ret, dump, _ = run_proc(
                    RNP, ['--homedir', RNPDIR, '--list-packets', tsk_path])
                self.assertEqual(ret, 0)
                self.assertNotIn('User ID', dump)
            # the key can sign/verify and encrypt/decrypt
            ret, cert, err = self.sop_run(['extract-cert', tsk_path])
            self.assertEqual(ret, 0, err)
            cert_path = os.path.join(WORKDIR, 'nouser%d.cert' % idx)
            with open(cert_path, 'w') as f:
                f.write(cert)
            payload = b'no userid key test\n'
            ret, sig, err = self.sop_run_bytes(['sign', tsk_path], payload)
            self.assertEqual(ret, 0, err)
            sig_path = os.path.join(WORKDIR, 'nouser%d.sig' % idx)
            with open(sig_path, 'wb') as f:
                f.write(sig)
            ret, _, verr = self.sop_run(['verify', sig_path, cert_path], payload)
            self.assertEqual(ret, 0, verr)

    def test_keys_mixed_public_secret(self):
        tsk = self.write_keyfile('mixed.alice.tsk', self.UID1, secret=True)
        other = self.write_keyfile('mixed.bob.cert', self.UID2)
        tsk_data = read_file_bytes(tsk)
        cert_data = read_file_bytes(other)
        for blob in [tsk_data + cert_data, cert_data + tsk_data]:
            ret, out, err = self.sop_run_bytes(['extract-cert'], blob)
            self.assertEqual(ret, 41, err)
            self.assertEqual(out, b'')
        # a mixed KEYS input is rejected before the signing key is inspected
        mixed_path = os.path.join(WORKDIR, 'mixed.keys')
        with open(mixed_path, 'wb') as f:
            f.write(tsk_data + cert_data)
        ret, out, err = self.sop_run_bytes(
            ['sign', '--with-key-password=@ENV:PW', mixed_path], b'payload',
            extra_env={'PW': PASSWORD})
        self.assertEqual(ret, 41, err)
        self.assertEqual(out, b'')
        # an encrypt --with-key-password must be a human-readable UTF-8 password
        badpw = os.path.join(WORKDIR, 'badpw.bin')
        with open(badpw, 'wb') as f:
            f.write(b'\xff\xfe')
        ret, out, err = self.sop_run_bytes(
            ['encrypt', '--with-key-password=' + badpw], b'payload')
        self.assertEqual(ret, 31, err)
        self.assertEqual(out, b'')
        emptypw = os.path.join(WORKDIR, 'emptypw')
        with open(emptypw, 'wb') as f:
            f.write(b'')
        ret, out, err = self.sop_run_bytes(
            ['encrypt', '--with-key-password=' + emptypw], b'payload')
        self.assertEqual(ret, 31, err)
        self.assertEqual(out, b'')

    def test_special_designators(self):
        src, sig = reg_workfiles('designator', '.txt', '.sig')
        random_text(src, 100)
        self.sign_file(src, sig, self.UID1, detached=True, armor=True)
        data = read_file_bytes(src)
        cert_text = self.export_cert(self.UID1)
        # @ENV: designators for SIGNATURES and CERTS inputs
        ret, out, err = self.sop_run(
            ['verify', '@ENV:SOPV_TEST_SIG', '@ENV:SOPV_TEST_CERT'], data,
            extra_env={'SOPV_TEST_SIG': file_text(sig), 'SOPV_TEST_CERT': cert_text})
        self.assertEqual(ret, 0)
        self.assertIn('"@ENV:SOPV_TEST_CERT"', out)
        # unset environment variable
        ret, _, err = self.sop_run(['verify', sig, '@ENV:SOPV_TEST_CERT'], data,
                                   extra_env={'SOPV_TEST_SIG': ''})
        self.assertEqual(ret, 61)
        # unknown special prefix
        ret, _, err = self.sop_run(['verify', sig, '@BOGUS:xyz'], data)
        self.assertEqual(ret, 71)
        # @ENV: is not valid for output
        ret, _, err = self.sop_run(
            ['inline-verify', '--verifications-out=@ENV:SOPV_TEST_OUT', '--',
             self.write_keyfile('designator.cert', self.UID1)],
            'no message')
        self.assertEqual(ret, 71)


class KeyringAudit(unittest.TestCase):

    AUDIT_TIME = 1751328000
    AUDIT_KEYRING = 'test_key_audit/keyring.asc'
    AUDIT_CLEAN = 'test_key_audit/clean.asc'
    AUDIT_PQC_PATH = 'test_key_audit/pqc-path.asc'

    REMEDIATIONS = {
        'legacy_hash':
            'Re-create the self-signatures with SHA-256 or a stronger hash algorithm.',
        'weak_algorithm':
            'Replace the key with an algorithm allowed by the security profile, for '
            'example Ed25519, ECDH, or ML-KEM-768+X25519.',
        'weak_key_size':
            'Use a key of at least 3072 bits, or migrate to Ed25519 or '
            'ML-DSA-65+Ed25519.',
        'weak_curve':
            'Use NIST P-256, NIST P-384, NIST P-521, brainpoolP384r1, brainpoolP512r1, '
            'Ed25519, Ed448, Curve25519, or Curve448.',
        'missing_expiration':
            'Set an expiration time of at most 50 years, for example with '
            'rnpkeys --set-expire.',
        'excessive_expiration':
            'Set an expiration time of at most 50 years.',
        'revoked_key':
            'Stop using the revoked key, remove it from active keyrings, and publish '
            'its revocation.',
        'expired_key':
            'Renew the key expiration with rnpkeys --set-expire, replace the key, or '
            'remove it from active keyrings.',
        'unknown_critical_notation':
            'Remove the critical notation or re-create the signature without it.',
        'unknown_critical_subpacket':
            'Remove the unknown critical subpacket or re-create the signature without it.',
        'inconsistent_key_flags':
            'Re-create the self-signature with key flags matching the algorithm '
            'capabilities.',
        'no_post_quantum_path':
            'Add a post-quantum subkey such as ML-KEM-768+X25519, or migrate to a '
            'version 6 certificate with ML-DSA-65+Ed25519 or ML-KEM-768+X25519.',
    }

    def audit_cmd(self, keyfile, extra=None):
        params = ['--keyfile', data_path(keyfile), '--audit', '--current-time',
                  str(self.AUDIT_TIME)]
        if extra:
            params += extra
        return run_proc(RNPK, params)

    def test_audit_keyring_findings(self):
        ret, out, err = self.audit_cmd(self.AUDIT_KEYRING, ['--json'])
        self.assertEqual(ret, 2, err)
        doc = json.loads(out)
        self.assertEqual(doc['schema_version'], 1)

        # The JSON document is stable across runs.
        ret2, out2, _ = self.audit_cmd(self.AUDIT_KEYRING, ['--json'])
        self.assertEqual(ret2, 2)
        self.assertEqual(out, out2)

        keys = {key['userids'][0]: key for key in doc['keys']}
        expected_uids = {
            'legacy-sha1@audit', 'legacy-md5@audit',
            'missing-expiration@audit', 'excessive-expiration@audit',
            'weak-size@audit', 'weak-size-warning@audit', 'weak-curve@audit',
            'revoked@audit', 'expired@audit', 'weak-algorithm@audit',
            'inconsistent-flags@audit', 'unknown-critical-subpacket@audit',
            'critical-key',
        }
        self.assertEqual(set(keys.keys()), expected_uids)

        all_checks = set()
        for key in doc['keys']:
            for finding in key['findings']:
                self.assertIn(finding['check'], self.REMEDIATIONS)
                self.assertEqual(finding['remediation'],
                                 self.REMEDIATIONS[finding['check']],
                                 str(key['userids']) + ': ' + str(finding))
                self.assertIn(finding['severity'], ('warning', 'failure'))
                self.assertTrue(finding['message'])
                self.assertTrue(finding['fingerprint'])
                all_checks.add(finding['check'])
        self.assertEqual(all_checks, set(self.REMEDIATIONS.keys()))

        expected = {
            'legacy_hash': [('legacy-sha1@audit', 'failure'),
                            ('legacy-md5@audit', 'failure')],
            'weak_algorithm': [('weak-algorithm@audit', 'failure')],
            'weak_key_size': [('weak-size@audit', 'failure'),
                              ('weak-size-warning@audit', 'warning')],
            'weak_curve': [('weak-curve@audit', 'warning')],
            'missing_expiration': [('missing-expiration@audit', 'warning')],
            'excessive_expiration': [('excessive-expiration@audit', 'warning')],
            'revoked_key': [('revoked@audit', 'failure')],
            'expired_key': [('expired@audit', 'failure')],
            'unknown_critical_notation': [('critical-key', 'failure')],
            'unknown_critical_subpacket': [('unknown-critical-subpacket@audit', 'failure')],
            'inconsistent_key_flags': [('inconsistent-flags@audit', 'warning')],
            'no_post_quantum_path': [('legacy-sha1@audit', 'warning')],
        }
        for check, owners in expected.items():
            for uid, severity in owners:
                findings = [f for f in keys[uid]['findings'] if f['check'] == check]
                self.assertTrue(findings, 'missing %s for %s' % (check, uid))
                self.assertEqual(findings[0]['severity'], severity, check + ' ' + uid)

        self.assertIn('SHA1', [f['message'] for f in keys['legacy-sha1@audit']['findings']
                               if f['check'] == 'legacy_hash'][0])
        self.assertIn('MD5', [f['message'] for f in keys['legacy-md5@audit']['findings']
                              if f['check'] == 'legacy_hash'][0])
        self.assertEqual(keys['weak-curve@audit']['curve'], 'secp256k1')
        self.assertEqual(keys['revoked@audit']['severity'], 'failure')
        self.assertEqual(keys['missing-expiration@audit']['severity'], 'warning')

        summary = doc['summary']
        self.assertEqual(summary['keys'], len(doc['keys']))
        total = sum(len(k['findings']) for k in doc['keys'])
        self.assertEqual(summary['findings'], total)
        self.assertEqual(summary['warnings'] + summary['failures'], total)
        self.assertEqual(summary['failures'], 10)
        self.assertEqual(summary['severity'], 'failure')

        # Validate against the documented JSON schema when jsonschema is available,
        # and always check the schema file's required field sets.
        schema_path = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                   '..', '..', 'docs', 'keyring-audit-schema.json')
        with open(schema_path) as f:
            schema = json.load(f)
        self.assertEqual(schema['properties']['schema_version']['const'], 1)
        try:
            import jsonschema
            jsonschema.validate(doc, schema)
        except ImportError:
            self.assertEqual(set(doc.keys()), {'schema_version', 'keys', 'summary'})
            for key in doc['keys']:
                self.assertTrue(set(
                    ['fingerprint', 'keyid', 'userids', 'version', 'algorithm', 'creation',
                     'expiration', 'key_flags', 'severity', 'findings']).issubset(key.keys()))
                for finding in key['findings']:
                    self.assertEqual(set(finding.keys()),
                                     {'check', 'severity', 'fingerprint', 'message',
                                      'remediation'})

    def test_audit_text_output(self):
        ret, out, err = self.audit_cmd(self.AUDIT_KEYRING)
        self.assertEqual(ret, 2, err)
        self.assertRegex(out, r'(?m)^Key [0-9A-F]+ \(revoked@audit\): failure$')
        self.assertIn('  failure: revoked_key: ', out)
        self.assertIn('    remediation: Stop using the revoked key,', out)
        self.assertIn('  warning: no_post_quantum_path: ', out)
        self.assertRegex(out, r'(?m)^Audited 13 key\(s\): \d+ finding\(s\) \(\d+ failure\(s\), '
                              r'\d+ warning\(s\)\)\.$')

    def test_audit_exit_codes(self):
        for uid, expected in [('revoked@audit', 2), ('expired@audit', 2),
                              ('legacy-sha1@audit', 2), ('missing-expiration@audit', 1),
                              ('weak-curve@audit', 1), ('inconsistent-flags@audit', 1)]:
            ret, _, err = self.audit_cmd(self.AUDIT_KEYRING, [uid])
            self.assertEqual(ret, expected, uid + ': ' + err)

        # Expiration is evaluated at --current-time.
        ret, out, _ = self.audit_cmd(self.AUDIT_KEYRING, [
            '--current-time', '1735689600', '--json', 'expired@audit'])
        self.assertEqual(ret, 1)
        doc = json.loads(out)
        checks = [f['check'] for f in doc['keys'][0]['findings']]
        self.assertNotIn('expired_key', checks)
        self.assertEqual(checks, ['no_post_quantum_path'])

        # An unknown filter fails with status 2 and a clear error.
        ret, _, err = self.audit_cmd(self.AUDIT_KEYRING, ['nobody@audit'])
        self.assertEqual(ret, 2)
        self.assertIn('Cannot find key matching "nobody@audit"', err)

    def test_audit_clean_keys(self):
        if RNP_CRYPTO_REFRESH:
            ret, out, err = self.audit_cmd(self.AUDIT_CLEAN, ['--json'])
            self.assertEqual(ret, 0, err)
            doc = json.loads(out)
            self.assertEqual(doc['summary'], {
                'keys': 1, 'findings': 0, 'warnings': 0, 'failures': 0,
                'severity': 'clean'})
            key = doc['keys'][0]
            self.assertEqual(key['userids'], ['clean@audit'])
            self.assertEqual(key['version'], 6)
            self.assertEqual(key['algorithm'], 'ED25519')
            self.assertEqual(key['findings'], [])
            ret, out, _ = self.audit_cmd(self.AUDIT_CLEAN)
            self.assertEqual(ret, 0)
            self.assertIn('Key ' + key['fingerprint'] + ' (clean@audit): clean', out)
        if RNP_PQC and RNP_CRYPTO_REFRESH:
            # A version 4 key with a post-quantum subkey has a post-quantum path.
            ret, out, err = self.audit_cmd(self.AUDIT_PQC_PATH, ['--json'])
            self.assertEqual(ret, 0, err)
            doc = json.loads(out)
            self.assertEqual(doc['summary']['severity'], 'clean')
            key = doc['keys'][0]
            self.assertEqual(key['version'], 4)
            self.assertEqual(key['userids'], ['pqc-path@audit'])
            self.assertEqual(key['findings'], [])

    def test_audit_empty_keyring(self):
        emptydir = os.path.join(WORKDIR, 'audit-empty')
        shutil.rmtree(emptydir, ignore_errors=True)
        os.mkdir(emptydir, 0o700)
        ret, out, _ = run_proc(RNPK, ['--homedir', emptydir, '--audit', '--json',
                                      '--current-time', str(self.AUDIT_TIME)])
        self.assertEqual(ret, 0)
        doc = json.loads(out)
        self.assertEqual(doc['keys'], [])
        self.assertEqual(doc['summary'], {
            'keys': 0, 'findings': 0, 'warnings': 0, 'failures': 0,
            'severity': 'clean'})

    def test_audit_security_profile_agreement(self):
        ret, out, err = self.audit_cmd(self.AUDIT_KEYRING, ['--json',
                                                            'legacy-sha1@audit'])
        self.assertEqual(ret, 2, err)
        checks = [f['check'] for f in json.loads(out)['keys'][0]['findings']]
        self.assertIn('legacy_hash', checks)

        # The option installs a VERIFY_KEY override rule in the FFI profile; the
        # audit queries the same rule engine and must drop the finding (and the
        # self-signature is now valid, restoring flags and expiration).
        ret, out, err = self.audit_cmd(self.AUDIT_KEYRING, [
            '--json', '--allow-sha1-key-sigs', 'legacy-sha1@audit'])
        self.assertEqual(ret, 1, err)
        checks = [f['check'] for f in json.loads(out)['keys'][0]['findings']]
        self.assertEqual(checks, ['no_post_quantum_path'])


class KeyListing(unittest.TestCase):
    """ rnpkeys --list-keys output formats: pretty (default), gpg and json. """

    KEYRING_1 = data_path(KEYRING_DIR_1)
    KEYRING_2 = data_path(KEYRING_DIR_2)
    KEYRING_5 = data_path(KEYRING_DIR_5)

    def list_keys(self, keyring, extra=None):
        params = ['--homedir', keyring, '--list-keys']
        if extra:
            params += extra
        return run_proc(RNPK, params)

    def test_list_keys_pretty_default(self):
        ret, out, err = self.list_keys(self.KEYRING_2)
        self.assertEqual(ret, 0, err)
        self.assertTrue(out.startswith('1 key found\n\n'), out)
        self.assertIn('pub  RSA 888  [ESCA]  created 2001-11-08', out)
        self.assertIn('fingerprint  c80a a54a a5c6 ac73 a373 6871 34ab e4bd', out)
        self.assertIn('uid          pgp2.6.3-test-key', out)
        # The default listing prints neither the short key ID nor ungrouped
        # fingerprints, and no deprecated usage labels.
        self.assertNotIn('dc70c124a50283f1', out)
        self.assertNotIn('c80aa54aa5c6ac73a373687134abe4bd', out)
        self.assertNotIn('Encrypt-Only', out)
        self.assertIsNone(re.search(r'[0-9a-f]{16}', out), out)

        # --list-keys=pretty and the -l alias produce the same output.
        _, pretty, _ = run_proc(RNPK, ['--homedir', self.KEYRING_2,
                                       '--list-keys=pretty'])
        self.assertEqual(pretty, out)
        _, short, _ = run_proc(RNPK, ['--homedir', self.KEYRING_2, '-l'])
        self.assertEqual(short, out)

    def test_list_keys_pretty_keyring(self):
        ret, out, err = self.list_keys(self.KEYRING_1)
        self.assertEqual(ret, 0, err)
        self.assertTrue(out.startswith('7 keys found\n\n'), out)
        self.assertIn('pub  RSA 1024', out)
        self.assertIn('pub  DSA 1024', out)
        self.assertIn('sub  ElGamal 1024', out)
        self.assertIn('sub  DSA 1024', out)
        self.assertIn('[SC]', out)
        self.assertIn('[E]', out)
        self.assertIn('[S]', out)
        self.assertIn('created 2017-07-20', out)
        if architecture()[0] == '32bit':
            self.assertIn('expires >=2038-01-19', out)
        else:
            self.assertIn('expires 2083-05-11', out)
        self.assertIn('expired 2017-11-20', out)
        for uid in ('key0-uid0', 'key0-uid1', 'key0-uid2',
                    'key1-uid0', 'key1-uid1', 'key1-uid2'):
            self.assertIn('uid          ' + uid, out)
        self.assertIn('fingerprint  be1c 4ab9 51f4 c2f6 b604 c7f8 2fca df05 ffa5 01bb', out)
        self.assertIn('fingerprint  a3e9 4de6 1a8c b229 413d 348e 5450 5a93 6a4a 970e', out)
        self.assertIsNone(re.search(r'[0-9a-f]{16}', out), out)

        # Subkeys follow their primary key with the same alignment.
        self.assertRegex(out, r'(?m)^sub  ElGamal 1024\s+\[E\]\s+created 2017-07-20$')

        # --secret labels the keys as secret.
        ret, out, err = self.list_keys(self.KEYRING_1, ['--secret'])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'(?m)^sec\s+RSA 1024\s+\[SC\]')
        self.assertRegex(out, r'(?m)^ssb\s+ElGamal 1024\s+\[E\]')
        self.assertNotRegex(out, r'(?m)^pub\s')

    def test_list_keys_pretty_with_sigs(self):
        ret, out, err = self.list_keys(self.KEYRING_2, ['--with-sigs'])
        self.assertEqual(ret, 0, err)
        self.assertIn('sig          dc70c124a50283f1  2001-11-08  pgp2.6.3-test-key', out)

        ret, out, err = self.list_keys(self.KEYRING_1, ['--with-sigs'])
        self.assertEqual(ret, 0, err)
        self.assertRegex(out, r'(?m)^      sig\s+2fcadf05ffa501bb\s+2017-07-29\s+key1-uid0$')
        self.assertRegex(out, r'(?m)^      sig\s+2fcadf05ffa501bb\s+2017-07-20\s+key1-uid0$')

    def test_list_keys_pretty_filters(self):
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                        '--list-keys', '2fcadf05ffa501bb'])
        self.assertEqual(ret, 0, err)
        self.assertTrue(out.startswith('3 keys found\n\n'), out)
        self.assertIn('be1c 4ab9 51f4 c2f6 b604 c7f8 2fca df05 ffa5 01bb', out)
        self.assertNotIn('e95a 3cbf 583a a80a 2ccc 53aa 7bc6 709b 15c2 3a4a', out)
        _, by_userid, _ = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                          '--list-keys', '--userid', '2fcadf05ffa501bb'])
        self.assertEqual(by_userid, out)

        ret, out, _ = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                      '--list-keys', '00000000'])
        self.assertEqual(ret, 1)
        self.assertEqual(out, 'Key(s) not found.\n')

    def test_list_keys_gpg_legacy(self):
        path = data_path('test_cli_rnpkeys') + os.sep
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_2,
                                        '--list-keys=gpg'])
        self.assertEqual(ret, 0, err)
        compare_file(path + 'keyring_2_list_keys', out, 'gpg key listing failed')
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_2,
                                        '--list-keys=gpg', '--with-sigs'])
        self.assertEqual(ret, 0, err)
        compare_file(path + 'keyring_2_list_sigs', out, 'gpg sig listing failed')

    def test_list_keys_json_document(self):
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                        '--list-keys=json'])
        self.assertEqual(ret, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc['schema_version'], 1)
        self.assertEqual(doc['summary'],
                         {'keys': 7, 'primary_keys': 2, 'subkeys': 5})
        self.assertEqual(len(doc['keys']), 2)
        self.check_schema(doc)
        # The JSON document is stable across runs.
        ret2, out2, _ = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                        '--list-keys=json'])
        self.assertEqual(ret2, 0)
        self.assertEqual(out, out2)

        keys = {key['fingerprint']: key for key in doc['keys']}
        key0 = keys['E95A3CBF583AA80A2CCC53AA7BC6709B15C23A4A']
        self.assertEqual(key0['role'], 'primary')
        self.assertEqual(key0['keyid'], '7BC6709B15C23A4A')
        self.assertEqual(key0['version'], 4)
        self.assertEqual(key0['algorithm'], 'RSA')
        self.assertEqual(key0['bits'], 1024)
        self.assertEqual(key0['creation'], 1500569820)
        self.assertEqual(key0['expiration'], 0)
        self.assertEqual(key0['key_flags'], 3)
        self.assertTrue(key0['secret'])
        self.assertEqual(key0['usage'], ['certify', 'sign'])
        self.assertTrue(key0['valid'])
        self.assertFalse(key0['expired'])
        self.assertFalse(key0['revoked'])
        self.assertEqual(key0['revokers'], [])
        self.assertEqual([u['userid'] for u in key0['userids']],
                         ['key0-uid0', 'key0-uid1', 'key0-uid2'])
        self.assertEqual(len(key0['subkeys']), 3)
        self.assertTrue(all(sub['role'] == 'subkey' for sub in key0['subkeys']))
        self.assertEqual(key0['subkeys'][1]['algorithm'], 'DSA')
        self.assertEqual(key0['subkeys'][1]['usage'], ['sign'])
        self.assertTrue(key0['subkeys'][1]['expired'])
        self.assertEqual(key0['subkeys'][1]['expiration'], 10627200)
        self.assertEqual(key0['subkeys'][1]['creation'], 1500569851)
        self.assertEqual(key0['subkeys'][0]['usage'], ['encrypt'])
        self.assertEqual(key0['subkeys'][0]['expiration'], 0)

        key1 = keys['BE1C4AB951F4C2F6B604C7F82FCADF05FFA501BB']
        self.assertEqual(key1['keyid'], '2FCADF05FFA501BB')
        self.assertEqual(key1['algorithm'], 'DSA')
        self.assertEqual(key1['creation'], 1500569946)
        self.assertEqual(key1['expiration'], 2076663808)
        self.assertEqual(key1['usage'], ['certify', 'sign'])
        self.assertEqual([u['userid'] for u in key1['userids']],
                         ['key1-uid0', 'key1-uid2', 'key1-uid1'])
        self.assertEqual(len(key1['subkeys']), 2)
        self.assertEqual(key1['subkeys'][0]['algorithm'], 'ELGAMAL')
        self.assertEqual(key1['subkeys'][0]['expiration'], 2076663808)
        self.assertEqual(key1['subkeys'][0]['usage'], ['encrypt'])
        self.assertEqual(key1['subkeys'][1]['expiration'], 0)
        # Without --with-sigs no signatures are collected.
        self.assertEqual(key1['signatures'], [])
        self.assertEqual(key1['userids'][0]['signatures'], [])

        # --json is equivalent to --list-keys=json.
        ret, via_flag, err = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                             '--list-keys', '--json'])
        self.assertEqual(ret, 0, err)
        self.assertEqual(via_flag, out)

    def test_list_keys_json_filters_and_modes(self):
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                        '--list-keys=json', '2fcadf05ffa501bb'])
        self.assertEqual(ret, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc['summary'], {'keys': 3, 'primary_keys': 1, 'subkeys': 2})
        self.assertEqual(len(doc['keys']), 1)
        self.assertEqual(doc['keys'][0]['keyid'], '2FCADF05FFA501BB')
        self.assertEqual(len(doc['keys'][0]['subkeys']), 2)
        _, by_userid, _ = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                          '--list-keys=json', '--userid', '2fcadf05ffa501bb'])
        self.assertEqual(by_userid, out)

        # Secret listing carries the same structure with secret material.
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                        '--list-keys=json', '--secret'])
        self.assertEqual(ret, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc['summary'], {'keys': 7, 'primary_keys': 2, 'subkeys': 5})
        for key in doc['keys']:
            self.assertTrue(key['secret'])
            for sub in key['subkeys']:
                self.assertTrue(sub['secret'])
        self.check_schema(doc)

        # --with-sigs populates the signature arrays.
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                        '--list-keys=json', '--with-sigs'])
        self.assertEqual(ret, 0, err)
        doc = json.loads(out)
        self.check_schema(doc)
        key1 = {k['keyid']: k for k in doc['keys']}['2FCADF05FFA501BB']
        self.assertEqual(len(key1['userids'][0]['signatures']), 1)
        sig = key1['userids'][0]['signatures'][0]
        self.assertEqual(sig['keyid'], '2FCADF05FFA501BB')
        self.assertEqual(sig['status'], 'valid')
        self.assertEqual(sig['creation'], 1501372449)
        self.assertEqual(sig['signer_userid'], 'key1-uid0')
        self.assertTrue(key1['subkeys'][0]['signatures'])
        self.assertEqual(key1['subkeys'][0]['signatures'][0]['status'], 'valid')

        # A filter with no match prints an empty document and exits 1.
        ret, out, _ = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                      '--list-keys=json', '00000000'])
        self.assertEqual(ret, 1)
        doc = json.loads(out)
        self.assertEqual(doc['keys'], [])
        self.assertEqual(doc['summary'], {'keys': 0, 'primary_keys': 0, 'subkeys': 0})
        self.check_schema(doc)

        # Multiple filters are rejected for JSON output.
        ret, _, err = run_proc(RNPK, ['--homedir', self.KEYRING_1,
                                      '--list-keys=json', 'key0', 'key1'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r'--list-keys=json accepts only a single key filter')

        # An explicit format wins over --json.
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_2,
                                        '--list-keys=pretty', '--json'])
        self.assertEqual(ret, 0, err)
        self.assertIn('pub  RSA 888', out)
        ret, out, err = run_proc(RNPK, ['--homedir', self.KEYRING_2,
                                        '--list-keys=gpg', '--json'])
        self.assertEqual(ret, 0, err)
        self.assertIn('pub   888/RSA', out)

        # Invalid format names are rejected at parse time.
        ret, _, err = run_proc(RNPK, ['--homedir', self.KEYRING_2,
                                      '--list-keys=bogus'])
        self.assertEqual(ret, 1)
        self.assertRegex(err, r"invalid --list-keys format 'bogus'")

    def test_list_keys_json_public_only(self):
        keyfile = data_path('keyrings/2/pubring.gpg')
        ret, out, err = run_proc(RNPK, ['--keyfile', keyfile, '--list-keys=json'])
        self.assertEqual(ret, 0, err)
        doc = json.loads(out)
        self.check_schema(doc)
        self.assertEqual(doc['summary'], {'keys': 1, 'primary_keys': 1, 'subkeys': 0})
        key = doc['keys'][0]
        self.assertEqual(key['fingerprint'], 'C80AA54AA5C6AC73A373687134ABE4BD')
        self.assertEqual(key['keyid'], 'DC70C124A50283F1')
        self.assertEqual(key['version'], 3)
        self.assertEqual(key['creation'], 1005209227)
        self.assertEqual(key['key_flags'], 47)
        self.assertFalse(key['secret'])
        self.assertEqual(key['bits'], 888)
        self.assertEqual(key['usage'], ['certify', 'sign', 'encrypt', 'authenticate'])
        self.assertEqual(key['userids'][0]['userid'], 'pgp2.6.3-test-key')
        ret, pretty, err = run_proc(RNPK, ['--keyfile', keyfile, '--list-keys'])
        self.assertEqual(ret, 0, err)
        self.assertNotIn('ssb', pretty)

    def test_terminal_escape_injection(self):
        '''User IDs and literal file names carrying control characters are
        escaped in text output, while JSON output stays valid JSON.'''
        home = os.path.join(WORKDIR, 'escape_home')
        os.mkdir(home, 0o700)
        uid = 'Evil \x1b[31mRED\x1b[0m \x07\x7f <escape@rnp>'
        rnp_genkey_rsa(uid, 1024, PASSWORD, home)

        def assert_escaped(out):
            for ch in ('\x1b', '\x07', '\x7f'):
                self.assertNotIn(ch, out)
            self.assertIn('\\x1b', out)

        # pretty and gpg key listings with signatures
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--list-keys',
                                         '--with-sigs', '--notty'])
        self.assertEqual(ret, 0, err)
        assert_escaped(out)
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--list-keys=gpg',
                                         '--with-sigs', '--notty'])
        self.assertEqual(ret, 0, err)
        assert_escaped(out)

        # audit text output, while the JSON output preserves the user ID
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--audit', '--notty'])
        assert_escaped(out)
        ret, out, err = run_proc(RNPK, ['--homedir', home, '--audit', '--json'])
        self.assertNotIn('\x1b', out)
        doc = json.loads(out)
        self.assertIn(uid, doc['keys'][0]['userids'])

        if RNP_PQC and RNP_CRYPTO_REFRESH:
            ret, out, err = run_proc(RNPK, ['--homedir', home, '--migrate-pqc',
                                            '--dry-run', '--batch', '--notty'])
            self.assertEqual(ret, 0, err)
            assert_escaped(out)

        # rnp --list-packets text output: user IDs are escaped...
        certfile = reg_workfiles('escape', '.cert')[0]
        ret, cert, err = run_proc(RNPK, ['--homedir', home, '--export-key', 'escape@rnp'])
        self.assertEqual(ret, 0, err)
        with open(certfile, 'w') as f:
            f.write(cert)
        ret, out, err = run_proc(RNP, ['--homedir', home, '--list-packets', certfile])
        self.assertEqual(ret, 0, err)
        assert_escaped(out)

        # ...and so are literal data file names
        def literal_packet(fname, data):
            body = b'b' + bytes([len(fname)]) + fname + (0).to_bytes(4, 'little') + data
            if len(body) < 192:
                hdr = bytes([0xC0 | 11, len(body)])
            elif len(body) < 8384:
                rest = len(body) - 192
                hdr = bytes([0xC0 | 11, (rest >> 8) + 192, rest & 0xff])
            else:
                hdr = bytes([0xC0 | 11, 255]) + len(body).to_bytes(4, 'big')
            return hdr + body

        litfile = reg_workfiles('escape', '.lit')[0]
        with open(litfile, 'wb') as f:
            f.write(literal_packet(b'evil \x1b[31mname\x1b[0m \x07\x7f.bin', b'data'))
        ret, out, err = run_proc(RNP, ['--list-packets', litfile])
        self.assertEqual(ret, 0, err)
        assert_escaped(out)

    def check_schema(self, doc):
        schema_path = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                   '..', '..', 'docs', 'key-listing-schema.json')
        with open(schema_path) as f:
            schema = json.load(f)
        self.assertEqual(schema['properties']['schema_version']['const'], 1)
        try:
            import jsonschema
            jsonschema.validate(doc, schema)
        except ImportError:
            self.assertEqual(set(doc.keys()), {'schema_version', 'keys', 'summary'})
            for key in doc['keys']:
                self.assertTrue(set([
                    'role', 'secret', 'fingerprint', 'keyid', 'version', 'algorithm',
                    'creation', 'expiration', 'key_flags', 'usage', 'valid', 'expired',
                    'revoked', 'revokers', 'userids', 'signatures',
                    'subkeys']).issubset(key.keys()))


class GpgTransientRetry(unittest.TestCase):
    ''' The transient gpg-agent failures (issues #2457, #2859) are recognized
        from the gpg output. The Rnp/GnuPG wrappers used by the Encrypt and
        Sign suites must expose that output and report it through CLIError,
        otherwise retry_transient() cannot see and retry such a failure. '''

    def test_wrapper_failure_carries_output(self):
        gpg = GnuPG(GPGHOME, GPG)
        gpg.password = PASSWORD
        gpg.userid = 'nonexistent@example.com'
        missing = os.path.join(WORKDIR, 'gpg-transient-missing.enc')
        self.assertFalse(gpg.decrypt(os.path.join(WORKDIR, 'gpg-transient-missing.dec'),
                                     missing))
        self.assertTrue(gpg.log.strip())
        with self.assertRaises(CLIError) as ctx:
            check_entity_result(False, True, gpg, 'decryption')
        self.assertEqual(ctx.exception.log, gpg.log)

    def test_transient_failure_retried(self):
        attempts = []

        def flaky():
            attempts.append(1)
            if len(attempts) == 1:
                raise CLIError('decryption failed',
                               'gpg: public key decryption failed: Corrupted protection\n')
            return 'done'

        self.assertEqual(retry_transient(flaky)(), 'done')
        self.assertEqual(len(attempts), 2)

    def test_permanent_failure_not_retried(self):
        attempts = []

        def failing():
            attempts.append(1)
            raise CLIError('decryption failed',
                           'gpg: public key decryption failed: Wrong secret key\n')

        with self.assertRaises(CLIError):
            retry_transient(failing)()
        self.assertEqual(len(attempts), 1)


def test_suites(tests):
    if hasattr(tests, '__iter__'):
        for x in tests:
            for y in test_suites(x):
                yield y
    else:
        yield tests.__class__.__name__

# Main thinghy


if __name__ == '__main__':
    rerun_transient_gpg_tests()

    main = unittest.main
    if not hasattr(main, 'USAGE'):
        main.USAGE = ''
    main.USAGE += ''.join([
                  "\nRNP test client specific flags:\n",
                  "  -w,\t\t Don't remove working directory\n",
                  "  -d,\t\t Enable debug messages\n"])

    LEAVE_WORKING_DIRECTORY = ("-w" in sys.argv)
    if LEAVE_WORKING_DIRECTORY:
        # -w must be removed as unittest doesn't expect it
        sys.argv.remove('-w')
    else:
        LEAVE_WORKING_DIRECTORY = os.getenv('RNP_KEEP_TEMP') is not None

    LVL = logging.INFO
    if "-d" in sys.argv:
        sys.argv.remove('-d')
        LVL = logging.DEBUG

    # list suites
    if '-ls' in sys.argv:
        tests = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
        for suite in set(test_suites(tests)):
            print(suite)
        sys.exit(0)

    setup(LVL)
    res = main(exit=False)

    if not LEAVE_WORKING_DIRECTORY:
        try:
            if RMWORKDIR:
                shutil.rmtree(WORKDIR)
            else:
                shutil.rmtree(RNPDIR)
                shutil.rmtree(GPGDIR)
        except Exception:
            # Ignore exception if something cannot be deleted
            pass

    sys.exit(not res.result.wasSuccessful())
