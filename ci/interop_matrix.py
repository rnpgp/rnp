#!/usr/bin/env python3
"""Interoperability matrix of rnp against GnuPG.

GnuPG is used as an external peer, the same way the CLI test suite uses it:
it generates the v4 keys and exchanges messages with rnp in both directions.
The rnp-only rows cover what GnuPG cannot speak yet (version 6 keys, SEIPD
v2 AEAD, the RFC 9980 post-quantum algorithms).

The output is a JSON document and a Markdown table with one row per
scenario: direction, algorithm and status (pass/fail/skip). The rows carry a
"kind" field: "interop" for valid OpenPGP messages exchanged between the
implementations and "malformed" for invalid-input fixtures that both
implementations must reject. Malformed fixtures are kept apart from the
valid-message interoperability results in the JSON and in a separate
Markdown table. Rows for capabilities the peer or rnp lacks (version 6 keys,
RFC 9980 post-quantum algorithms) are explicit skips with the reason
recorded. Pass --timings to also record the median time of the producing and
the consuming operation, in the JSON and as table columns; it is meant for
local runs, the CI result carries the statuses only.
"""

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

PASSWORD = "password"
PAYLOAD_SIZE = 1024 * 1024
TEXT_PAYLOAD_SIZE = 64 * 1024


def run(cmd, stdin_data=None, pass_fds=(), timeout=180):
    proc = subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=pass_fds,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def password_pipe(password=PASSWORD):
    # rnpkeys asks for the password twice when it generates or protects a
    # key, so the pipe carries two lines.
    r, w = os.pipe()
    os.write(w, (password + "\n" + password + "\n").encode())
    os.close(w)
    return r


def run_with_password(cmd, password=PASSWORD):
    r = password_pipe(password)
    try:
        return run(cmd + ["--pass-fd", str(r)], pass_fds=(r,))
    finally:
        os.close(r)


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def write_bytes(path, data):
    with open(path, "wb") as f:
        f.write(data)


def short_error(err, limit=160):
    lines = [line.strip() for line in err.decode(errors="replace").splitlines() if line.strip()]
    return lines[-1][:limit] if lines else "<no output>"


def first_packet_end(data):
    """Offset just past the first OpenPGP packet, or 0 when it cannot be
    determined (partial body length, malformed header)."""
    if not data or not (data[0] & 0x80):
        return 0
    ctb = data[0]
    if ctb & 0x40:
        if len(data) < 2:
            return 0
        l1 = data[1]
        if l1 < 192:
            pos, length = 2, l1
        elif l1 < 224:
            if len(data) < 3:
                return 0
            pos, length = 3, ((l1 - 192) << 8) + data[2] + 192
        elif l1 == 255:
            if len(data) < 6:
                return 0
            pos, length = 6, int.from_bytes(data[2:6], "big")
        else:
            return 0
        end = pos + length
        return end if end <= len(data) else 0
    lt = ctb & 0x03
    if lt == 3:
        return len(data)
    size = {0: 1, 1: 2, 2: 4}[lt]
    if len(data) < 1 + size:
        return 0
    length = int.from_bytes(data[1:1 + size], "big")
    end = 1 + size + length
    return end if end <= len(data) else 0


def insert_unknown_packet(data, after_first=True):
    """Insert an unknown non-critical packet (private/experimental tag 61,
    RFC 9580 section 4.3) into a message stream: after the first packet by
    default, or at the start of the stream."""
    unknown = bytes([0xC0 | 61, 3, 0x01, 0x02, 0x03])
    if after_first:
        end = first_packet_end(data)
        if end:
            return data[:end] + unknown + data[end:]
    return unknown + data


class Matrix:
    def __init__(self, args):
        self.rnp = args.rnp
        self.rnpkeys = args.rnpkeys
        self.gpg = args.gpg
        self.repeats = args.repeats
        self.timings = args.timings
        self.workdir = args.workdir or tempfile.mkdtemp(prefix="rnp-interop-")
        self.rnp_home = os.path.join(self.workdir, "rnp-home")
        self.gpg_home = os.path.join(self.workdir, "gpg-home")
        self.malformed_dir = os.path.join(self.workdir, "malformed")
        self.malformed_rnp_home = os.path.join(self.workdir, "malformed-rnp-home")
        self.malformed_gpg_home = os.path.join(self.workdir, "malformed-gpg-home")
        self.data = os.path.join(self.workdir, "payload.bin")
        self.rows = []
        self.environment = {}
        self.artifacts = {}
        self.rnp_v6_classical_ok = False
        self.peer_v6_support = (False, "not probed")
        self.peer_alg_support = {}

    # -- environment -----------------------------------------------------

    def setup(self):
        for d in (self.rnp_home, self.gpg_home, self.malformed_dir,
                  self.malformed_rnp_home, self.malformed_gpg_home):
            os.makedirs(d, mode=0o700, exist_ok=True)
        self.payload = os.urandom(PAYLOAD_SIZE)
        with open(self.data, "wb") as f:
            f.write(self.payload)
        # Cleartext signatures canonicalise line endings and carry text, so
        # those rows sign a text file instead of the binary payload.
        line = b"The quick brown fox jumps over the lazy dog 0123456789.\n"
        self.text_payload = line * (TEXT_PAYLOAD_SIZE // len(line))
        self.text = os.path.join(self.workdir, "payload.txt")
        with open(self.text, "wb") as f:
            f.write(self.text_payload)

        rc, out, _ = run([self.rnp, "--version"])
        self.environment["rnp_version"] = out.decode(errors="replace").strip() if rc == 0 else "unknown"
        rc, out, _ = run([self.gpg, "--version"])
        self.environment["gpg_version"] = out.decode(errors="replace").splitlines()[0] if rc == 0 else "unknown"

        self._gpg_generate("rsa@interop", "rsa3072", "rsa3072")
        self._gpg_generate("ecc@interop", "ed25519", "cv25519")
        self.rnp_rsa_ok = self._rnp_generate("root@interop", "RSA", "RSA")
        self.rnp_v6_ok = self._rnp_generate(
            "rnpv6@interop", "ML-DSA-65+ED25519", "ML-KEM-768+X25519"
        )
        self.rnp_v6_classical_ok = self._rnp_generate_expert(
            "rnpv6classic@interop", "23"
        )
        self._import_keys()
        self._probe_capabilities()
        self._build_malformed_fixtures()

    def _gpg_generate(self, userid, primary_alg, sub_alg):
        cmd = [
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "--quick-generate-key", userid, primary_alg, "sign,cert", "never",
        ]
        rc, _, err = run(cmd)
        if rc != 0:
            raise RuntimeError(f"gpg key generation failed for {userid}: {err.decode(errors='replace')}")
        rc, out, err = run([
            self.gpg, "--homedir", self.gpg_home, "--with-colons", "--list-keys", userid,
        ])
        fpr = None
        for line in out.decode().splitlines():
            parts = line.split(":")
            if parts[0] == "fpr":
                fpr = parts[9]
                break
        if sub_alg and fpr:
            rc, _, err = run([
                self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
                "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
                "--quick-add-key", fpr, sub_alg, "encr", "never",
            ])
            if rc != 0:
                raise RuntimeError(f"gpg subkey generation failed for {userid}: {err.decode(errors='replace')}")

    def _rnp_generate(self, userid, alg, sub_alg):
        def attempt(extra):
            r = password_pipe()
            try:
                cmd = [
                    self.rnpkeys, "--homedir", self.rnp_home, "--generate-key",
                    "--userid", userid, "--pass-fd", str(r),
                ] + extra
                return run(cmd, pass_fds=(r,))
            finally:
                os.close(r)

        rc, _, err = attempt(["--alg", alg, "--sub-alg", sub_alg])
        if rc != 0 and alg == "RSA":
            # rnp before 0.19 has no --alg/--sub-alg: its default key is RSA.
            rc, _, err = attempt([])
        if rc != 0:
            self.environment.setdefault("notes", []).append(
                f"rnp key generation for {userid} ({alg}/{sub_alg}) failed: "
                + short_error(err)
            )
        return rc == 0

    def _rnp_generate_expert(self, userid, choice):
        """Generate a key through the interactive expert menu of rnpkeys.
        Choice 23 selects a version 6 ED25519 + X25519 key."""
        cmd = [
            self.rnpkeys, "--homedir", self.rnp_home, "--password", PASSWORD,
            "--notty", "--userid", userid, "--generate-key", "--expert",
        ]
        rc, _, err = run(cmd, stdin_data=(choice + "\n").encode())
        if rc != 0:
            self.environment.setdefault("notes", []).append(
                f"rnp key generation for {userid} (expert menu {choice}) failed: "
                + short_error(err)
            )
        return rc == 0

    def _rnp_export_key(self, userid, secret, path):
        r = password_pipe()
        try:
            extra = ["--export-key"] + (["--secret"] if secret else [])
            rc, out, err = run(
                [self.rnpkeys, "--homedir", self.rnp_home, "--userid", userid,
                 "--pass-fd", str(r)] + extra,
                pass_fds=(r,),
            )
        finally:
            os.close(r)
        if rc != 0 or not out:
            return False, err
        write_bytes(path, out)
        return True, b""

    def _probe_gpg_key_support(self, userid):
        """Probe whether GnuPG supports the key version and algorithms of an
        rnp-generated key by importing it into a scratch homedir. On success
        the key is imported into the matrix GnuPG homedir for the rows.
        Returns (supported, reason)."""
        tag = userid.split("@")[0]
        probe_home = os.path.join(self.workdir, f"gpg-probe-{tag}")
        os.makedirs(probe_home, mode=0o700, exist_ok=True)
        pubfile = os.path.join(self.workdir, f"probe-{tag}.pub.asc")
        secfile = os.path.join(self.workdir, f"probe-{tag}.sec.asc")
        ok, err = self._rnp_export_key(userid, False, pubfile)
        if not ok:
            return False, f"rnp key export failed: {short_error(err)}"
        ok, err = self._rnp_export_key(userid, True, secfile)
        if not ok:
            return False, f"rnp secret key export failed: {short_error(err)}"
        rc, _, err = run([self.gpg, "--homedir", probe_home, "--batch", "--yes",
                          "--import", pubfile, secfile])
        if rc != 0:
            shutil.rmtree(probe_home, ignore_errors=True)
            lines = [line.strip() for line in err.decode(errors="replace").splitlines()
                     if line.strip()]
            cleaned = [line[5:] if line.startswith("gpg: ") else line for line in lines]
            reason = next(
                (line for line in cleaned
                 if "unknown version" in line or "unsupported" in line.lower()),
                cleaned[0] if cleaned else "GnuPG rejected the key",
            )
            return False, reason
        rc, out, err = run([self.gpg, "--homedir", probe_home, "--with-colons",
                            "--list-keys", userid])
        shutil.rmtree(probe_home, ignore_errors=True)
        if rc != 0 or b"pub:" not in out:
            return False, "GnuPG did not list the imported key"
        rc, _, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "--import", pubfile, secfile,
        ])
        if rc != 0:
            return False, short_error(err)
        return True, ""

    def _probe_capabilities(self):
        pqc_probe = (False, "rnp post-quantum key generation unavailable")
        if self.rnp_v6_ok:
            pqc_probe = self._probe_gpg_key_support("rnpv6@interop")
        self.peer_alg_support = {
            "ML-DSA-65+Ed25519": pqc_probe,
            "ML-KEM-768+X25519": pqc_probe,
        }
        if self.rnp_v6_classical_ok:
            self.peer_v6_support = self._probe_gpg_key_support("rnpv6classic@interop")
        elif pqc_probe[0]:
            self.peer_v6_support = pqc_probe
        else:
            self.peer_v6_support = (False, "rnp version 6 key generation unavailable")
        self.environment["capabilities"] = {
            "rnp_v6_classical": self.rnp_v6_classical_ok,
            "rnp_v6_pqc": self.rnp_v6_ok,
            "gpg_v6": {
                "supported": self.peer_v6_support[0],
                "reason": self.peer_v6_support[1],
            },
            "gpg_algorithms": {
                alg: {"supported": ok, "reason": reason}
                for alg, (ok, reason) in self.peer_alg_support.items()
            },
        }

    def v6_skip(self, alg=None):
        """Reason to skip a version 6 scenario, or None when it can run."""
        if alg:
            if not self.rnp_v6_ok:
                return f"rnp lacks {alg} key support"
            ok, reason = self.peer_alg_support.get(alg, (False, "not probed"))
            if not ok:
                return f"GnuPG lacks {alg} support: {reason}"
            return None
        if not self.rnp_v6_classical_ok:
            return "rnp lacks version 6 key support"
        ok, reason = self.peer_v6_support
        if not ok:
            return f"GnuPG lacks version 6 key support: {reason}"
        return None

    def _build_malformed_fixtures(self):
        """Create the invalid-input fixtures in their own directory so they
        stay apart from the valid messages exchanged by the interop rows."""
        prefix = self.malformed_dir

        def path(name):
            return os.path.join(prefix, name)

        valid_enc = path("valid-encrypted.bin")
        rc, err = self.rnp_encrypt("ecc@interop", self.data, valid_enc, armor=False)
        if rc != 0:
            raise RuntimeError(f"failed to create encrypted fixture: {short_error(err)}")
        enc_data = read_bytes(valid_enc)
        write_bytes(path("truncated-encrypted.bin"), enc_data[: len(enc_data) // 2])
        corrupted = bytearray(enc_data)
        corrupted[-20] ^= 0x01
        write_bytes(path("corrupted-encrypted.bin"), bytes(corrupted))

        valid_sig = path("valid-signature.sig")
        rc, err = self.rnp_sign("rsa@interop", self.data, valid_sig, armor=False)
        if rc != 0:
            raise RuntimeError(f"failed to create signature fixture: {short_error(err)}")
        sig_data = bytearray(read_bytes(valid_sig))
        sig_data[-4] ^= 0x01
        write_bytes(path("corrupted-signature.sig"), bytes(sig_data))

        rc, out, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--armor", "--export", "rsa@interop",
        ])
        if rc != 0 or not out:
            raise RuntimeError(f"failed to export key fixture: {short_error(err)}")
        write_bytes(path("truncated-key.asc"), out[: len(out) // 2])

    def _import_keys(self):
        # Import the GnuPG-generated keys into rnp.
        for userid in ("rsa@interop", "ecc@interop"):
            for flags in (["--export"], ["--export-secret-keys"]):
                rc, out, _ = run([
                    self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
                    "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
                    "--armor",
                ] + flags + [userid])
                if rc != 0:
                    raise RuntimeError(f"gpg export failed for {userid}")
                keyfile = os.path.join(self.workdir, userid.split("@")[0] + ".asc")
                with open(keyfile, "wb") as f:
                    f.write(out)
                rc, _, err = run([self.rnpkeys, "--homedir", self.rnp_home,
                                  "--import-key", keyfile])
                if rc != 0:
                    raise RuntimeError(
                        f"rnp import failed for {userid}: "
                        + err.decode(errors="replace").strip()[:200])
        # Import the rnp-generated RSA key into GnuPG.
        if not self.rnp_rsa_ok:
            return
        for extra in (["--export-key"], ["--export-key", "--secret"]):
            r = password_pipe()
            try:
                rc, out, err = run(
                    [self.rnpkeys, "--homedir", self.rnp_home, "--userid",
                     "root@interop", "--pass-fd", str(r)] + extra,
                    pass_fds=(r,),
                )
            finally:
                os.close(r)
            if rc == 0 and out:
                keyfile = os.path.join(
                    self.workdir, "root-pub.asc" if extra == ["--export-key"] else "root-sec.asc")
                with open(keyfile, "wb") as f:
                    f.write(out)
                run([self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
                     "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
                     "--import", keyfile])

    # -- operations ------------------------------------------------------

    def rnp_sign(self, userid, src, dst, armor=True):
        return self.rnp_sign_multi([userid], src, dst, armor=armor)

    def rnp_sign_multi(self, userids, src, dst, detached=True, armor=True, compress=None):
        cmd = [self.rnp, "--homedir", self.rnp_home]
        for userid in userids:
            cmd += ["--userid", userid]
        cmd += ["--sign"]
        if detached:
            cmd += ["--detach"]
        if armor:
            cmd += ["--armor"]
        if not detached:
            if compress:
                cmd += ["--" + compress, "-z", "6"]
            else:
                cmd += ["-z", "0"]
        r = password_pipe()
        try:
            rc, _, err = run(
                cmd + ["--output", dst, "--pass-fd", str(r), src], pass_fds=(r,)
            )
        finally:
            os.close(r)
        return rc, err

    def rnp_sign_message(self, userids, src, dst, armor=True, compress=None):
        return self.rnp_sign_multi(
            userids, src, dst, detached=False, armor=armor, compress=compress
        )

    def rnp_verify(self, src, sig, out=None):
        cmd = [self.rnp, "--homedir", self.rnp_home, "--verify", sig, "--source", src]
        if out:
            cmd += ["--output", out]
        rc, _, err = run(cmd)
        return rc, err

    def rnp_verify_count(self, src, sig):
        rc, out, err = run(
            [self.rnp, "--homedir", self.rnp_home, "--verify", sig, "--source", src]
        )
        count = (out + err).count(b"Good signature")
        return rc, err, count

    def rnp_verify_message(self, src, out):
        rc, stdout, err = run([
            self.rnp, "--homedir", self.rnp_home, "--verify", "--output", out, src,
        ])
        count = (stdout + err).count(b"Good signature")
        return rc, err, count

    def gpg_sign(self, userid, src, dst, armor=True):
        return self.gpg_sign_multi([userid], src, dst, armor=armor)

    def gpg_sign_multi(self, userids, src, dst, detached=True, armor=True, compress=None):
        cmd = [
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
        ]
        if armor:
            cmd += ["--armor"]
        for userid in userids:
            cmd += ["-u", userid]
        if compress:
            cmd += ["--compress-algo", compress, "--compress-level", "6"]
        elif not detached:
            cmd += ["--no-compress"]
        cmd += ["--detach-sign" if detached else "--sign", "-o", dst, src]
        rc, _, err = run(cmd)
        return rc, err

    def gpg_sign_message(self, userids, src, dst, armor=True, compress=None):
        return self.gpg_sign_multi(
            userids, src, dst, detached=False, armor=armor, compress=compress
        )

    def gpg_verify(self, src, sig, out=None):
        cmd = [self.gpg, "--homedir", self.gpg_home, "--batch", "--yes", "--verify"]
        if out:
            cmd += ["--output", out]
        cmd += [sig, src]
        rc, _, err = run(cmd)
        return rc, err

    def gpg_verify_count(self, src, sig):
        rc, out, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--status-fd", "1", "--verify", sig, src,
        ])
        count = sum(1 for line in out.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG"))
        return rc, err, count

    def gpg_verify_message(self, src, out):
        rc, status, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "--status-fd", "1", "--output", out, "--decrypt", src,
        ])
        count = sum(1 for line in status.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG"))
        return rc, err, count

    def rnp_encrypt(self, recipient, src, dst, aead=None, legacy=False, armor=True,
                    compress=None, nowrap=False):
        cmd = [
            self.rnp, "--homedir", self.rnp_home, "--recipient", recipient, "--encrypt",
        ]
        if armor:
            cmd += ["--armor"]
        if nowrap:
            cmd += ["--no-wrap"]
        if compress:
            cmd += ["--" + compress, "-z", "6"]
        cmd += ["--output", dst, src]
        if aead:
            cmd += ["--aead=" + aead]
        if legacy:
            rc, _, err = run(cmd + ["--allow-legacy-encryption"])
            if rc == 0 or b"unrecognized option" not in err:
                return rc, err
            # rnp before 0.19 accepts PKCS#1 v1.5 encryption without a flag.
        rc, _, err = run(cmd)
        return rc, err

    def rnp_sign_encrypt(self, userid, recipient, src, dst, armor=True, compress=None,
                         nowrap=False):
        cmd = [
            self.rnp, "--homedir", self.rnp_home, "--userid", userid,
            "--recipient", recipient, "--sign", "--encrypt",
        ]
        if armor:
            cmd += ["--armor"]
        if nowrap:
            cmd += ["--no-wrap"]
        if compress:
            cmd += ["--" + compress, "-z", "6"]
        else:
            cmd += ["-z", "0"]
        r = password_pipe()
        try:
            rc, _, err = run(
                cmd + ["--output", dst, "--pass-fd", str(r), src], pass_fds=(r,)
            )
        finally:
            os.close(r)
        return rc, err

    def rnp_decrypt(self, src, dst):
        r = password_pipe()
        try:
            rc, _, err = run([
                self.rnp, "--homedir", self.rnp_home, "--output", dst,
                "--decrypt", "--pass-fd", str(r), src,
            ], pass_fds=(r,))
        finally:
            os.close(r)
        return rc, err

    def rnp_decrypt_verified(self, src, dst):
        r = password_pipe()
        try:
            rc, out, err = run([
                self.rnp, "--homedir", self.rnp_home, "--output", dst,
                "--decrypt", "--pass-fd", str(r), src,
            ], pass_fds=(r,))
        finally:
            os.close(r)
        count = (out + err).count(b"Good signature")
        return rc, err, count

    def gpg_encrypt(self, recipient, src, dst, armor=True, compress=None, nowrap=False):
        cmd = [
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--always-trust", "-r", recipient,
        ]
        if armor:
            cmd += ["--armor"]
        if nowrap:
            cmd += ["--no-literal"]
        if compress:
            cmd += ["--compress-algo", compress, "--compress-level", "6"]
        cmd += ["-o", dst, "--encrypt", src]
        rc, _, err = run(cmd)
        return rc, err

    def gpg_sign_encrypt(self, userid, recipient, src, dst, armor=True, compress=None):
        cmd = [
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "--always-trust", "-u", userid, "-r", recipient,
        ]
        if armor:
            cmd += ["--armor"]
        if compress:
            cmd += ["--compress-algo", compress, "--compress-level", "6"]
        else:
            cmd += ["--no-compress"]
        cmd += ["-o", dst, "--sign", "--encrypt", src]
        rc, _, err = run(cmd)
        return rc, err

    def gpg_decrypt(self, src, dst):
        rc, _, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "-o", dst, "--decrypt", src,
        ])
        return rc, err

    def gpg_decrypt_verified(self, src, dst):
        rc, status, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "--status-fd", "1", "-o", dst, "--decrypt", src,
        ])
        count = sum(1 for line in status.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG"))
        return rc, err, count

    def rnp_import_file(self, homedir, path):
        rc, _, err = run([self.rnpkeys, "--homedir", homedir, "--import-key", path])
        return rc, err

    def gpg_import_file(self, homedir, path):
        rc, _, err = run([self.gpg, "--homedir", homedir, "--batch", "--yes", "--import", path])
        return rc, err

    def rnp_verify_file(self, sig, out=None):
        cmd = [self.rnp, "--homedir", self.rnp_home, "--verify"]
        if out:
            cmd += ["--output", out]
        cmd += [sig]
        rc, _, err = run(cmd)
        return rc, err

    def gpg_verify_file(self, sig, out):
        rc, _, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--output", out, "--decrypt", sig,
        ])
        return rc, err

    def rnp_clearsign(self, userid, src, dst):
        r = password_pipe()
        try:
            rc, _, err = run([
                self.rnp, "--homedir", self.rnp_home, "--userid", userid,
                "--clearsign", "--output", dst, "--pass-fd", str(r), src,
            ], pass_fds=(r,))
        finally:
            os.close(r)
        return rc, err

    def gpg_clearsign(self, userid, src, dst):
        rc, _, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "--armor", "-u", userid, "--clearsign", "-o", dst, src,
        ])
        return rc, err

    def payload_matches(self, path, expected, strip_eol=False):
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return False
        if strip_eol:
            # The line ending in front of the signature delimiter is not part
            # of the signed text; rnp <= 0.18.1 wrote an extra CRLF there that
            # some verifiers surface as part of the output.
            data = data.rstrip(b"\r\n")
            expected = expected.rstrip(b"\r\n")
        return data == expected

    def checked(self, fn, out_path, expected=None, text=False):
        rc, err = fn()
        if rc == 0 and not self.payload_matches(
            out_path, self.payload if expected is None else expected, strip_eol=text
        ):
            return 1, b"output payload differs from the input"
        return rc, err

    def checked_verified(self, fn, out_path, expected_count=1):
        """Run a verification step returning (rc, err, valid_signature_count),
        require the expected number of valid signatures and the payload."""
        rc, err, count = fn()
        if rc != 0:
            return rc, err
        if count != expected_count:
            return 1, f"expected {expected_count} valid signature(s), got {count}".encode()
        if not self.payload_matches(out_path, self.payload):
            return 1, b"output payload differs from the input"
        return 0, b""

    def checked_count(self, fn, expected_count=1):
        """Run a signature verification step returning (rc, err, count) and
        require the expected number of valid signatures."""
        rc, err, count = fn()
        if rc != 0:
            return rc, err
        if count != expected_count:
            return 1, f"expected {expected_count} valid signature(s), got {count}".encode()
        return 0, b""

    def rejects(self, fn, label):
        """A malformed-input step succeeds when the implementation rejects it."""
        rc, err = fn()
        if rc == 0:
            return 1, f"{label} accepted the malformed fixture".encode()
        return 0, b""

    def with_unknown_packet(self, src, dst, after_first=True):
        write_bytes(dst, insert_unknown_packet(read_bytes(src), after_first=after_first))
        return 0, b""

    # -- reporting -------------------------------------------------------

    def add_row(self, name, family, producer, consumer, steps, skip=None, outputs=(),
                kind="interop", repeats=None):
        """steps: list of (label, callable returning (rc, err)); outputs: files the steps create."""
        if skip:
            self.rows.append({
                "scenario": name, "kind": kind, "family": family, "producer": producer,
                "consumer": consumer, "status": "skip", "reason": skip,
            })
            print(f"skip {name}: {skip}", file=sys.stderr)
            return self.rows[-1]
        status = "pass"
        record_timings = self.timings and kind == "interop"
        times = {"producer": [], "consumer": []}
        messages = []
        runs = self.repeats if repeats is None else repeats
        for i in range(runs):
            # rnp does not overwrite an existing output file, so every timed
            # run starts from a clean set of outputs.
            for path in outputs:
                try:
                    os.remove(path)
                except OSError:
                    pass
            for label, fn in steps:
                start = time.perf_counter() if record_timings else 0.0
                try:
                    rc, err = fn()
                except Exception as e:  # noqa: BLE001
                    rc, err = 1, str(e).encode()
                if rc != 0:
                    status = "fail"
                    messages.append(f"{label}: {err.decode(errors='replace').strip()[:200]}")
                    break
                if record_timings:
                    times[label].append((time.perf_counter() - start) * 1000.0)
            if status != "pass":
                break
        row = {
            "scenario": name,
            "kind": kind,
            "family": family,
            "producer": producer,
            "consumer": consumer,
            "status": status,
        }
        for label, vals in times.items():
            if vals:
                row[f"{label}_ms"] = round(statistics.median(vals), 2)
        if messages:
            row["error"] = messages[0]
        self.rows.append(row)
        print(f"{status:4} {name}" + (f" :: {messages[0]}" if messages else ""),
              file=sys.stderr)
        return row

    def run_matrix(self):
        w = lambda name: os.path.join(self.workdir, name)

        # Detached signatures, RSA: rnp -> gpg and gpg -> rnp.
        self.add_row(
            "rsa detached signature, rnp -> gpg", "sign/verify", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign("rsa@interop", self.data, w("rsa.rnp.sig"))),
                ("consumer", lambda: self.gpg_verify(self.data, w("rsa.rnp.sig"))),
            ],
            outputs=[w("rsa.rnp.sig")],
        )
        self.add_row(
            "rsa detached signature, gpg -> rnp", "sign/verify", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign("rsa@interop", self.data, w("rsa.gpg.sig"))),
                ("consumer", lambda: self.rnp_verify(self.data, w("rsa.gpg.sig"))),
            ],
            outputs=[w("rsa.gpg.sig")],
        )
        # Detached signatures, Ed25519.
        self.add_row(
            "ed25519 detached signature, rnp -> gpg", "sign/verify", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign("ecc@interop", self.data, w("ecc.rnp.sig"))),
                ("consumer", lambda: self.gpg_verify(self.data, w("ecc.rnp.sig"))),
            ],
            outputs=[w("ecc.rnp.sig")],
        )
        self.add_row(
            "ed25519 detached signature, gpg -> rnp", "sign/verify", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign("ecc@interop", self.data, w("ecc.gpg.sig"))),
                ("consumer", lambda: self.rnp_verify(self.data, w("ecc.gpg.sig"))),
            ],
            outputs=[w("ecc.gpg.sig")],
        )
        # Cleartext signatures.
        self.add_row(
            "cleartext signature, rnp -> gpg", "clearsign", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_clearsign("rsa@interop", self.text, w("rsa.rnp.clear.asc"))),
                ("consumer", lambda: self.checked(
                    lambda: self.gpg_verify_file(w("rsa.rnp.clear.asc"), w("rsa.rnp.clear.out")),
                    w("rsa.rnp.clear.out"), self.text_payload, text=True)),
            ],
            outputs=[w("rsa.rnp.clear.asc"), w("rsa.rnp.clear.out")],
        )
        self.add_row(
            "cleartext signature, gpg -> rnp", "clearsign", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_clearsign("rsa@interop", self.text, w("rsa.gpg.clear.asc"))),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_verify_file(w("rsa.gpg.clear.asc"), w("rsa.gpg.clear.out")),
                    w("rsa.gpg.clear.out"), self.text_payload, text=True)),
            ],
            outputs=[w("rsa.gpg.clear.asc"), w("rsa.gpg.clear.out")],
        )
        # Encryption, RSA (PKESK v3, SEIPD v1).
        self.add_row(
            "rsa encryption, rnp -> gpg", "encrypt/decrypt", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_encrypt(
                    "rsa@interop", self.data, w("rsa.rnp.gpg"), legacy=True)),
                ("consumer", lambda: self.checked(
                    lambda: self.gpg_decrypt(w("rsa.rnp.gpg"), w("rsa.rnp.out")),
                    w("rsa.rnp.out"))),
            ],
            outputs=[w("rsa.rnp.gpg"), w("rsa.rnp.out")],
            skip=None if self.rnp_rsa_ok else "rnp RSA key generation unavailable",
        )
        self.add_row(
            "rsa encryption, gpg -> rnp", "encrypt/decrypt", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_encrypt("rsa@interop", self.data, w("rsa.gpg.asc"))),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_decrypt(w("rsa.gpg.asc"), w("rsa.gpg.out")),
                    w("rsa.gpg.out"))),
            ],
            outputs=[w("rsa.gpg.asc"), w("rsa.gpg.out")],
        )
        # Encryption, Curve25519 ECDH.
        self.add_row(
            "curve25519 encryption, rnp -> gpg", "encrypt/decrypt", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_encrypt("ecc@interop", self.data, w("ecc.rnp.pgp"))),
                ("consumer", lambda: self.checked(
                    lambda: self.gpg_decrypt(w("ecc.rnp.pgp"), w("ecc.rnp.out")),
                    w("ecc.rnp.out"))),
            ],
            outputs=[w("ecc.rnp.pgp"), w("ecc.rnp.out")],
        )
        self.add_row(
            "curve25519 encryption, gpg -> rnp", "encrypt/decrypt", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_encrypt("ecc@interop", self.data, w("ecc.gpg.asc"))),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_decrypt(w("ecc.gpg.asc"), w("ecc.gpg.out")),
                    w("ecc.gpg.out"))),
            ],
            outputs=[w("ecc.gpg.asc"), w("ecc.gpg.out")],
        )
        # rnp-only capabilities: version 6 keys, SEIPD v2, post-quantum.
        skip_v6 = None if self.rnp_v6_ok else "rnp has no ML-DSA-65+Ed25519 key support"
        self.add_row(
            "v6 + ML-DSA-65+Ed25519 detached signature, rnp -> rnp", "post-quantum", "rnp", "rnp",
            [
                ("producer", lambda: self.rnp_sign("rnpv6@interop", self.data, w("pq.sig"))),
                ("consumer", lambda: self.rnp_verify(self.data, w("pq.sig"))),
            ],
            outputs=[w("pq.sig")],
            skip=skip_v6,
        )
        self.add_row(
            "SEIPD v2 (AEAD-OCB) with ML-KEM-768+X25519, rnp -> rnp", "aead", "rnp", "rnp",
            [
                ("producer", lambda: self.rnp_encrypt("rnpv6@interop", self.data, w("aead.pgp"), aead="OCB")),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_decrypt(w("aead.pgp"), w("aead.out")),
                    w("aead.out"))),
            ],
            outputs=[w("aead.pgp"), w("aead.out")],
            skip=skip_v6,
        )

        # Multiple signatures over one document.
        self.add_row(
            "multiple detached signatures (RSA + Ed25519), rnp -> gpg",
            "multi-signature", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign_multi(
                    ["rsa@interop", "ecc@interop"], self.data, w("multi.rnp.sig"))),
                ("consumer", lambda: self.checked_count(
                    lambda: self.gpg_verify_count(self.data, w("multi.rnp.sig")), 2)),
            ],
            outputs=[w("multi.rnp.sig")],
        )
        self.add_row(
            "multiple detached signatures (RSA + Ed25519), gpg -> rnp",
            "multi-signature", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign_multi(
                    ["rsa@interop", "ecc@interop"], self.data, w("multi.gpg.sig"))),
                ("consumer", lambda: self.checked_count(
                    lambda: self.rnp_verify_count(self.data, w("multi.gpg.sig")), 2)),
            ],
            outputs=[w("multi.gpg.sig")],
        )
        self.add_row(
            "multiple signatures in a signed message (RSA + Ed25519), gpg -> rnp",
            "multi-signature", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign_message(
                    ["rsa@interop", "ecc@interop"], self.data, w("multi.gpg.msg"), armor=False)),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.rnp_verify_message(w("multi.gpg.msg"), w("multi.gpg.out")),
                    w("multi.gpg.out"), 2)),
            ],
            outputs=[w("multi.gpg.msg"), w("multi.gpg.out")],
        )

        # Compressed and armored combinations.
        self.add_row(
            "zlib-compressed armored signed message, rnp -> gpg", "structure", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign_message(
                    ["rsa@interop"], self.data, w("zlib-signed-rnp.asc"),
                    armor=True, compress="zlib")),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.gpg_verify_message(
                        w("zlib-signed-rnp.asc"), w("zlib-signed-rnp.out")),
                    w("zlib-signed-rnp.out"))),
            ],
            outputs=[w("zlib-signed-rnp.asc"), w("zlib-signed-rnp.out")],
        )
        self.add_row(
            "zlib-compressed armored signed message, gpg -> rnp", "structure", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign_message(
                    ["rsa@interop"], self.data, w("zlib-signed-gpg.asc"),
                    armor=True, compress="zlib")),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.rnp_verify_message(
                        w("zlib-signed-gpg.asc"), w("zlib-signed-gpg.out")),
                    w("zlib-signed-gpg.out"))),
            ],
            outputs=[w("zlib-signed-gpg.asc"), w("zlib-signed-gpg.out")],
        )
        self.add_row(
            "zip-compressed binary signed message, rnp -> gpg", "structure", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign_message(
                    ["rsa@interop"], self.data, w("zip-signed-rnp.bin"),
                    armor=False, compress="zip")),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.gpg_verify_message(
                        w("zip-signed-rnp.bin"), w("zip-signed-rnp.out")),
                    w("zip-signed-rnp.out"))),
            ],
            outputs=[w("zip-signed-rnp.bin"), w("zip-signed-rnp.out")],
        )
        self.add_row(
            "zip-compressed binary signed message, gpg -> rnp", "structure", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign_message(
                    ["rsa@interop"], self.data, w("zip-signed-gpg.bin"),
                    armor=False, compress="zip")),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.rnp_verify_message(
                        w("zip-signed-gpg.bin"), w("zip-signed-gpg.out")),
                    w("zip-signed-gpg.out"))),
            ],
            outputs=[w("zip-signed-gpg.bin"), w("zip-signed-gpg.out")],
        )
        self.add_row(
            "zlib-compressed armored encrypted message, rnp -> gpg", "structure", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_encrypt(
                    "rsa@interop", self.data, w("zlib-enc-rnp.asc"),
                    armor=True, compress="zlib", legacy=True)),
                ("consumer", lambda: self.checked(
                    lambda: self.gpg_decrypt(w("zlib-enc-rnp.asc"), w("zlib-enc-rnp.out")),
                    w("zlib-enc-rnp.out"))),
            ],
            outputs=[w("zlib-enc-rnp.asc"), w("zlib-enc-rnp.out")],
        )
        self.add_row(
            "zip-compressed armored encrypted message, gpg -> rnp", "structure", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_encrypt(
                    "rsa@interop", self.data, w("zip-enc-gpg.asc"),
                    armor=True, compress="zip")),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_decrypt(w("zip-enc-gpg.asc"), w("zip-enc-gpg.out")),
                    w("zip-enc-gpg.out"))),
            ],
            outputs=[w("zip-enc-gpg.asc"), w("zip-enc-gpg.out")],
        )

        # Interleaved encrypted and signed layers: signed messages inside an
        # encrypted packet stream without an intermediate literal packet, and
        # single-pass signed-and-encrypted messages.
        self.add_row(
            "interleaved encrypted(signed) layers, rnp -> gpg", "layers", "rnp", "gpg",
            [
                ("sign", lambda: self.rnp_sign_message(
                    ["rsa@interop"], self.data, w("inter-signed-rnp.bin"), armor=False)),
                ("producer", lambda: self.rnp_encrypt(
                    "ecc@interop", w("inter-signed-rnp.bin"), w("inter-rnp.pgp"),
                    armor=False, nowrap=True)),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.gpg_verify_message(
                        w("inter-rnp.pgp"), w("inter-rnp.out")),
                    w("inter-rnp.out"))),
            ],
            outputs=[w("inter-signed-rnp.bin"), w("inter-rnp.pgp"), w("inter-rnp.out")],
        )
        self.add_row(
            "interleaved encrypted(signed) layers, gpg -> rnp", "layers", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign_message(
                    ["rsa@interop"], self.data, w("inter-signed-gpg.bin"), armor=False)),
                ("encrypt", lambda: self.gpg_encrypt(
                    "ecc@interop", w("inter-signed-gpg.bin"), w("inter-gpg.pgp"),
                    armor=False, nowrap=True)),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.rnp_decrypt_verified(
                        w("inter-gpg.pgp"), w("inter-gpg.out")),
                    w("inter-gpg.out"))),
            ],
            outputs=[w("inter-signed-gpg.bin"), w("inter-gpg.pgp"), w("inter-gpg.out")],
        )
        self.add_row(
            "signed and encrypted message, rnp -> gpg", "layers", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign_encrypt(
                    "rsa@interop", "ecc@interop", self.data, w("sign-enc-rnp.asc"),
                    armor=True, compress="zlib")),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.gpg_decrypt_verified(
                        w("sign-enc-rnp.asc"), w("sign-enc-rnp.out")),
                    w("sign-enc-rnp.out"))),
            ],
            outputs=[w("sign-enc-rnp.asc"), w("sign-enc-rnp.out")],
        )
        self.add_row(
            "signed and encrypted message, gpg -> rnp", "layers", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign_encrypt(
                    "rsa@interop", "ecc@interop", self.data, w("sign-enc-gpg.asc"),
                    armor=True, compress="zip")),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.rnp_decrypt_verified(
                        w("sign-enc-gpg.asc"), w("sign-enc-gpg.out")),
                    w("sign-enc-gpg.out"))),
            ],
            outputs=[w("sign-enc-gpg.asc"), w("sign-enc-gpg.out")],
        )

        # Unknown non-critical packets (RFC 9580, section 4.3) may appear
        # anywhere in a packet stream and must be ignored.
        self.add_row(
            "unknown non-critical packet in signed message, rnp -> gpg",
            "unknown-packet", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign_message(
                    ["rsa@interop"], self.data, w("unk-signed-rnp.bin"), armor=False)),
                ("inject", lambda: self.with_unknown_packet(
                    w("unk-signed-rnp.bin"), w("unk-signed-rnp-injected.bin"),
                    after_first=False)),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.gpg_verify_message(
                        w("unk-signed-rnp-injected.bin"), w("unk-signed-rnp.out")),
                    w("unk-signed-rnp.out"))),
            ],
            outputs=[w("unk-signed-rnp.bin"), w("unk-signed-rnp-injected.bin"),
                     w("unk-signed-rnp.out")],
        )
        self.add_row(
            "unknown non-critical packet in signed message, gpg -> rnp",
            "unknown-packet", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign_message(
                    ["rsa@interop"], self.data, w("unk-signed-gpg.bin"),
                    armor=False, compress=None)),
                ("inject", lambda: self.with_unknown_packet(
                    w("unk-signed-gpg.bin"), w("unk-signed-gpg-injected.bin"),
                    after_first=False)),
                ("consumer", lambda: self.checked_verified(
                    lambda: self.rnp_verify_message(
                        w("unk-signed-gpg-injected.bin"), w("unk-signed-gpg.out")),
                    w("unk-signed-gpg.out"))),
            ],
            outputs=[w("unk-signed-gpg.bin"), w("unk-signed-gpg-injected.bin"),
                     w("unk-signed-gpg.out")],
        )
        self.add_row(
            "unknown non-critical packet in encrypted message, rnp -> gpg",
            "unknown-packet", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_encrypt(
                    "ecc@interop", self.data, w("unk-enc-rnp.pgp"), armor=False)),
                ("inject", lambda: self.with_unknown_packet(
                    w("unk-enc-rnp.pgp"), w("unk-enc-rnp-injected.pgp"))),
                ("consumer", lambda: self.checked(
                    lambda: self.gpg_decrypt(
                        w("unk-enc-rnp-injected.pgp"), w("unk-enc-rnp.out")),
                    w("unk-enc-rnp.out"))),
            ],
            outputs=[w("unk-enc-rnp.pgp"), w("unk-enc-rnp-injected.pgp"), w("unk-enc-rnp.out")],
        )
        self.add_row(
            "unknown non-critical packet in encrypted message, gpg -> rnp",
            "unknown-packet", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_encrypt(
                    "ecc@interop", self.data, w("unk-enc-gpg.pgp"), armor=False)),
                ("inject", lambda: self.with_unknown_packet(
                    w("unk-enc-gpg.pgp"), w("unk-enc-gpg-injected.pgp"))),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_decrypt(
                        w("unk-enc-gpg-injected.pgp"), w("unk-enc-gpg.out")),
                    w("unk-enc-gpg.out"))),
            ],
            outputs=[w("unk-enc-gpg.pgp"), w("unk-enc-gpg-injected.pgp"), w("unk-enc-gpg.out")],
        )

        # RFC 9580 version 6 cross-implementation cases. The keys are
        # generated by rnp and imported by GnuPG when the peer supports the
        # key version; peers that lack version 6 keys or an algorithm are
        # reported as explicit skips with the reason.
        v6_skip = self.v6_skip()
        self.add_row(
            "v6 Ed25519 detached signature, rnp -> gpg", "v6", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign(
                    "rnpv6classic@interop", self.data, w("v6-rnp.sig"))),
                ("consumer", lambda: self.checked_count(
                    lambda: self.gpg_verify_count(self.data, w("v6-rnp.sig")))),
            ],
            outputs=[w("v6-rnp.sig")],
            skip=v6_skip,
        )
        self.add_row(
            "v6 Ed25519 detached signature, gpg -> rnp", "v6", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign(
                    "rnpv6classic@interop", self.data, w("v6-gpg.sig"))),
                ("consumer", lambda: self.checked_count(
                    lambda: self.rnp_verify_count(self.data, w("v6-gpg.sig")))),
            ],
            outputs=[w("v6-gpg.sig")],
            skip=v6_skip,
        )
        self.add_row(
            "v6 X25519 encryption, rnp -> gpg", "v6", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_encrypt(
                    "rnpv6classic@interop", self.data, w("v6-enc-rnp.asc"))),
                ("consumer", lambda: self.checked(
                    lambda: self.gpg_decrypt(w("v6-enc-rnp.asc"), w("v6-enc-rnp.out")),
                    w("v6-enc-rnp.out"))),
            ],
            outputs=[w("v6-enc-rnp.asc"), w("v6-enc-rnp.out")],
            skip=v6_skip,
        )
        self.add_row(
            "v6 X25519 encryption, gpg -> rnp", "v6", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_encrypt(
                    "rnpv6classic@interop", self.data, w("v6-enc-gpg.asc"))),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_decrypt(w("v6-enc-gpg.asc"), w("v6-enc-gpg.out")),
                    w("v6-enc-gpg.out"))),
            ],
            outputs=[w("v6-enc-gpg.asc"), w("v6-enc-gpg.out")],
            skip=v6_skip,
        )

        dsa_skip = self.v6_skip("ML-DSA-65+Ed25519")
        self.add_row(
            "v6 ML-DSA-65+Ed25519 detached signature, rnp -> gpg",
            "v6-post-quantum", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_sign(
                    "rnpv6@interop", self.data, w("v6-pq-rnp.sig"))),
                ("consumer", lambda: self.checked_count(
                    lambda: self.gpg_verify_count(self.data, w("v6-pq-rnp.sig")))),
            ],
            outputs=[w("v6-pq-rnp.sig")],
            skip=dsa_skip,
        )
        self.add_row(
            "v6 ML-DSA-65+Ed25519 detached signature, gpg -> rnp",
            "v6-post-quantum", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_sign(
                    "rnpv6@interop", self.data, w("v6-pq-gpg.sig"))),
                ("consumer", lambda: self.checked_count(
                    lambda: self.rnp_verify_count(self.data, w("v6-pq-gpg.sig")))),
            ],
            outputs=[w("v6-pq-gpg.sig")],
            skip=dsa_skip,
        )
        kem_skip = self.v6_skip("ML-KEM-768+X25519")
        self.add_row(
            "v6 ML-KEM-768+X25519 encryption, rnp -> gpg",
            "v6-post-quantum", "rnp", "gpg",
            [
                ("producer", lambda: self.rnp_encrypt(
                    "rnpv6@interop", self.data, w("v6-pq-enc-rnp.asc"), aead="OCB")),
                ("consumer", lambda: self.checked(
                    lambda: self.gpg_decrypt(
                        w("v6-pq-enc-rnp.asc"), w("v6-pq-enc-rnp.out")),
                    w("v6-pq-enc-rnp.out"))),
            ],
            outputs=[w("v6-pq-enc-rnp.asc"), w("v6-pq-enc-rnp.out")],
            skip=kem_skip,
        )
        self.add_row(
            "v6 ML-KEM-768+X25519 encryption, gpg -> rnp",
            "v6-post-quantum", "gpg", "rnp",
            [
                ("producer", lambda: self.gpg_encrypt(
                    "rnpv6@interop", self.data, w("v6-pq-enc-gpg.asc"))),
                ("consumer", lambda: self.checked(
                    lambda: self.rnp_decrypt(
                        w("v6-pq-enc-gpg.asc"), w("v6-pq-enc-gpg.out")),
                    w("v6-pq-enc-gpg.out"))),
            ],
            outputs=[w("v6-pq-enc-gpg.asc"), w("v6-pq-enc-gpg.out")],
            skip=kem_skip,
        )

        # Malformed-input fixtures: kept apart from the valid-message
        # interoperability rows (kind="malformed", separate Markdown table).
        m = lambda name: os.path.join(self.malformed_dir, name)
        self.add_row(
            "truncated encrypted message is rejected", "malformed-input",
            "malformed fixture", "rnp, gpg",
            [
                ("rnp rejects", lambda: self.rejects(
                    lambda: self.rnp_decrypt(m("truncated-encrypted.bin"), w("mal.out")),
                    "rnp")),
                ("gpg rejects", lambda: self.rejects(
                    lambda: self.gpg_decrypt(m("truncated-encrypted.bin"), w("mal.out")),
                    "gpg")),
            ],
            kind="malformed", repeats=1,
        )
        self.add_row(
            "corrupted encrypted message is rejected", "malformed-input",
            "malformed fixture", "rnp, gpg",
            [
                ("rnp rejects", lambda: self.rejects(
                    lambda: self.rnp_decrypt(m("corrupted-encrypted.bin"), w("mal.out")),
                    "rnp")),
                ("gpg rejects", lambda: self.rejects(
                    lambda: self.gpg_decrypt(m("corrupted-encrypted.bin"), w("mal.out")),
                    "gpg")),
            ],
            kind="malformed", repeats=1,
        )
        self.add_row(
            "corrupted detached signature is rejected", "malformed-input",
            "malformed fixture", "rnp, gpg",
            [
                ("rnp rejects", lambda: self.rejects(
                    lambda: self.rnp_verify(self.data, m("corrupted-signature.sig")),
                    "rnp")),
                ("gpg rejects", lambda: self.rejects(
                    lambda: self.gpg_verify(self.data, m("corrupted-signature.sig")),
                    "gpg")),
            ],
            kind="malformed", repeats=1,
        )
        self.add_row(
            "truncated key import is rejected", "malformed-input",
            "malformed fixture", "rnp, gpg",
            [
                ("rnp rejects", lambda: self.rejects(
                    lambda: self.rnp_import_file(self.malformed_rnp_home, m("truncated-key.asc")),
                    "rnp")),
                ("gpg rejects", lambda: self.rejects(
                    lambda: self.gpg_import_file(self.malformed_gpg_home, m("truncated-key.asc")),
                    "gpg")),
            ],
            kind="malformed", repeats=1,
        )

    # -- output ----------------------------------------------------------

    def to_json(self):
        return {
            "environment": self.environment,
            "repeats": self.repeats,
            "payload_bytes": PAYLOAD_SIZE,
            "rows": self.rows,
        }

    def to_markdown(self, timings=False):
        def cell(text):
            return str(text).replace("|", "\\|").replace("\n", " ").strip()

        lines = []
        sections = [
            ("interop", "Interoperability scenarios"),
            ("malformed", "Malformed-input fixtures (expected rejection, not interoperability)"),
        ]
        for kind, title in sections:
            rows = [r for r in self.rows if r.get("kind", "interop") == kind]
            if not rows:
                continue
            lines.append(f"### {title}")
            lines.append("")
            if timings and kind == "interop":
                lines.append(
                    "| Scenario | Family | Producer | Consumer | Status | Notes "
                    "| Producer (ms) | Consumer (ms) |")
                lines.append("| --- | --- | --- | --- | --- | --- | ---: | ---: |")
            else:
                lines.append(
                    "| Scenario | Family | Producer | Consumer | Status | Notes |")
                lines.append("| --- | --- | --- | --- | --- | --- |")
            for r in rows:
                note = r.get("reason") or r.get("error", "")
                line = "| {scenario} | {family} | {producer} | {consumer} | {status} | {note} |".format(
                    scenario=cell(r["scenario"]), family=r["family"],
                    producer=r["producer"], consumer=r["consumer"],
                    status=r["status"], note=cell(note),
                )
                if timings and kind == "interop":
                    line += " {p} | {c} |".format(
                        p=r.get("producer_ms", ""), c=r.get("consumer_ms", ""))
                lines.append(line)
            lines.append("")
        env = self.environment
        lines.append(f"rnp: {env.get('rnp_version', 'unknown').splitlines()[0]}")
        lines.append(f"GnuPG: {env.get('gpg_version', 'unknown')}")
        if timings:
            lines.append(f"payload: {PAYLOAD_SIZE} bytes, median of {self.repeats} runs")
        else:
            lines.append(f"payload: {PAYLOAD_SIZE} bytes")
        for note in env.get("notes", []):
            lines.append(f"note: {note}")
        return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rnp", default=shutil.which("rnp") or "rnp")
    parser.add_argument("--rnpkeys", default=shutil.which("rnpkeys") or "rnpkeys")
    parser.add_argument("--gpg", default=shutil.which("gpg") or shutil.which("gpg2") or "gpg")
    parser.add_argument("--workdir", default="")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--json", default="")
    parser.add_argument("--markdown", default="")
    parser.add_argument("--timings", action="store_true",
                        help="record the per-operation median time in the JSON and Markdown output")
    args = parser.parse_args()

    matrix = Matrix(args)
    matrix.setup()
    matrix.run_matrix()

    doc = matrix.to_json()
    markdown = matrix.to_markdown(timings=args.timings)
    if args.json:
        with open(args.json, "w") as f:
            json.dump(doc, f, indent=2)
    if args.markdown:
        with open(args.markdown, "w") as f:
            f.write(markdown)
    sys.stdout.write(markdown)

    failed = [r["scenario"] for r in matrix.rows if r["status"] == "fail"]
    if failed:
        print(f"failed scenarios: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
