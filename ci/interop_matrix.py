#!/usr/bin/env python3
"""Interoperability matrix of rnp against GnuPG.

GnuPG is used as an external peer, the same way the CLI test suite uses it:
it generates the v4 keys and exchanges messages with rnp in both directions.
The rnp-only rows cover what GnuPG cannot speak yet (version 6 keys, SEIPD
v2 AEAD, the RFC 9980 post-quantum algorithms).

The output is a JSON document and a Markdown table with one row per
scenario: direction, algorithm and status (pass/fail/skip). Pass --timings
to also record the median time of the producing and the consuming
operation, in the JSON and as table columns; it is meant for local runs,
the CI result carries the statuses only.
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
        self.data = os.path.join(self.workdir, "payload.bin")
        self.rows = []
        self.environment = {}
        self.artifacts = {}

    # -- environment -----------------------------------------------------

    def setup(self):
        for d in (self.rnp_home, self.gpg_home):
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
        self._import_keys()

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
                + err.decode(errors="replace").strip().splitlines()[-1][:160]
            )
        return rc == 0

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

    def rnp_sign(self, userid, src, dst, alg_hint=None):
        r = password_pipe()
        try:
            rc, _, err = run([
                self.rnp, "--homedir", self.rnp_home, "--userid", userid,
                "--sign", "--detach", "--armor", "--output", dst, "--pass-fd", str(r), src,
            ], pass_fds=(r,))
        finally:
            os.close(r)
        return rc, err

    def rnp_verify(self, src, sig, out=None):
        cmd = [self.rnp, "--homedir", self.rnp_home, "--verify", sig, "--source", src]
        if out:
            cmd += ["--output", out]
        rc, _, err = run(cmd)
        return rc, err

    def gpg_sign(self, userid, src, dst):
        rc, _, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "--armor", "-u", userid, "--detach-sign", "-o", dst, src,
        ])
        return rc, err

    def gpg_verify(self, src, sig, out=None):
        cmd = [self.gpg, "--homedir", self.gpg_home, "--batch", "--yes", "--verify"]
        if out:
            cmd += ["--output", out]
        cmd += [sig, src]
        rc, _, err = run(cmd)
        return rc, err

    def rnp_encrypt(self, recipient, src, dst, aead=None, legacy=False):
        cmd = [
            self.rnp, "--homedir", self.rnp_home, "--recipient", recipient,
            "--encrypt", "--armor", "--output", dst, src,
        ]
        if aead:
            cmd += ["--aead=" + aead]
        if legacy:
            rc, _, err = run(cmd + ["--allow-legacy-encryption"])
            if rc == 0 or b"unrecognized option" not in err:
                return rc, err
            # rnp before 0.19 accepts PKCS#1 v1.5 encryption without a flag.
        rc, _, err = run(cmd)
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

    def gpg_encrypt(self, recipient, src, dst):
        rc, _, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--always-trust", "-r", recipient, "--armor", "-o", dst, "--encrypt", src,
        ])
        return rc, err

    def gpg_decrypt(self, src, dst):
        rc, _, err = run([
            self.gpg, "--homedir", self.gpg_home, "--batch", "--yes",
            "--pinentry-mode", "loopback", "--passphrase", PASSWORD,
            "-o", dst, "--decrypt", src,
        ])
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

    # -- reporting -------------------------------------------------------

    def add_row(self, name, family, producer, consumer, steps, skip=None, outputs=()):
        """steps: list of (label, callable returning (rc, err)); outputs: files the steps create."""
        if skip:
            self.rows.append({
                "scenario": name, "family": family, "producer": producer,
                "consumer": consumer, "status": "skip", "reason": skip,
            })
            print(f"skip {name}: {skip}", file=sys.stderr)
            return self.rows[-1]
        status = "pass"
        times = {"producer": [], "consumer": []}
        messages = []
        runs = self.repeats
        for i in range(runs):
            # rnp does not overwrite an existing output file, so every timed
            # run starts from a clean set of outputs.
            for path in outputs:
                try:
                    os.remove(path)
                except OSError:
                    pass
            for label, fn in steps:
                start = time.perf_counter() if self.timings else 0.0
                try:
                    rc, err = fn()
                except Exception as e:  # noqa: BLE001
                    rc, err = 1, str(e).encode()
                if rc != 0:
                    status = "fail"
                    messages.append(f"{label}: {err.decode(errors='replace').strip()[:200]}")
                    break
                if self.timings:
                    times[label].append((time.perf_counter() - start) * 1000.0)
            if status != "pass":
                break
        row = {
            "scenario": name,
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

    # -- output ----------------------------------------------------------

    def to_json(self):
        return {
            "environment": self.environment,
            "repeats": self.repeats,
            "payload_bytes": PAYLOAD_SIZE,
            "rows": self.rows,
        }

    def to_markdown(self, timings=False):
        if timings:
            header = ("| Scenario | Family | Producer | Consumer | Status | Producer (ms) | Consumer (ms) |",
                      "| --- | --- | --- | --- | --- | ---: | ---: |")
        else:
            header = ("| Scenario | Family | Producer | Consumer | Status |",
                      "| --- | --- | --- | --- | --- |")
        lines = list(header)
        for r in self.rows:
            line = "| {scenario} | {family} | {producer} | {consumer} | {status} |".format(
                scenario=r["scenario"], family=r["family"], producer=r["producer"],
                consumer=r["consumer"], status=r["status"],
            )
            if timings:
                line += " {p} | {c} |".format(p=r.get("producer_ms", ""), c=r.get("consumer_ms", ""))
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
