"""Live TLS 1.3 & Post-Quantum wire-flight, certificate, MTU, and RFC 6928 IW10 probe."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import math
from pathlib import Path
import re
import selectors
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any

ETH_MSS_BYTES = 1460
IW10_BYTES = 14600

# Calibrated directly from live OpenSSL 3.6.2 ML-KEM-1024 + ML-DSA-87 wire captures:
#   2-cert Server Flight 2 = 21,530 B; 3-cert = 29,065 B (delta = 7,535 B per intermediate cert)
#   ML-KEM-1024 ClientHello = 1,707 B; IETF PLANTS MTC (h=24, SHA-256) Server Flight 2 = 10,007 B.
CNSA2_CLIENT_HELLO_BYTES = 1707
CNSA2_F2_BASE_1CERT = 13995
CNSA2_F2_PER_EXTRA_CERT = 7535
PLANTS_MTC_H24_F2_BYTES = 10007


def find_openssl() -> str:
    """Locate the newest OpenSSL binary on PATH or Homebrew (preferring 3.5+ with PQC)."""
    candidates = [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/homebrew/bin/openssl",
        "/opt/openssl-3.6.2/bin/openssl",
        shutil.which("openssl") or "",
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            return cand
    return "openssl"


def openssl_version_info(ossl: str | None = None) -> dict[str, Any]:
    """Return OpenSSL version string and whether native ML-KEM / ML-DSA groups are available."""
    bin_path = ossl or find_openssl()
    ver = subprocess.run([bin_path, "version"], capture_output=True, text=True)
    ver_str = ver.stdout.strip() if ver.returncode == 0 else "unknown"
    grps = subprocess.run([bin_path, "list", "-kem-algorithms"], capture_output=True, text=True)
    has_pqc = grps.returncode == 0 and ("ML-KEM" in grps.stdout or "MLKEM" in grps.stdout)
    return {"binary": bin_path, "version": ver_str, "supports_native_pqc": has_pqc}


def _parse_sclient_metadata(text: str) -> dict[str, Any]:
    """Extract negotiated TLS version, cipher, key-exchange group, signature, and chain depth."""
    meta: dict[str, Any] = {
        "protocol": None,
        "ciphersuite": None,
        "key_exchange_group": None,
        "is_pqc_key_exchange": False,
        "peer_signature_type": None,
        "cert_chain_depth": 0,
        "cert_subjects": [],
    }
    for ln in text.splitlines():
        s = ln.strip()
        m_proto = re.match(r"^Protocol(?:\s+version)?\s*:\s*(.+)$", s)
        m_ciph = re.match(r"^(?:Ciphersuite|Cipher)\s*:\s*(.+)$", s)
        m_new = re.match(r"^New,\s*(TLSv[0-9.]+),\s*Cipher is\s*(\S+)", s)
        if m_proto:
            meta["protocol"] = m_proto.group(1).strip()
        elif m_ciph:
            meta["ciphersuite"] = m_ciph.group(1).strip()
        elif m_new:
            meta["protocol"] = meta["protocol"] or m_new.group(1).strip()
            meta["ciphersuite"] = meta["ciphersuite"] or m_new.group(2).strip()
        elif "Peer Temp Key:" in s or "Server Temp Key:" in s:
            val = s.split(":", 1)[1].strip()
            meta["key_exchange_group"] = val
            upper = val.upper()
            if any(tok in upper for tok in ("MLKEM", "ML-KEM", "KYBER", "FRODO", "BIKE", "HQC")):
                meta["is_pqc_key_exchange"] = True
        elif "Negotiated TLS1.3 group:" in s:
            val = s.split(":", 1)[1].strip()
            meta["key_exchange_group"] = val
            if any(tok in val.upper() for tok in ("MLKEM", "ML-KEM", "KYBER")):
                meta["is_pqc_key_exchange"] = True
        elif "Peer signature type:" in s:
            meta["peer_signature_type"] = s.split(":", 1)[1].strip()

    # Count certificates in chain from -showcerts or depth lines
    pem_blocks = re.findall(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", text)
    chain_lines = re.findall(r"^\s*\d+\s+s:(.+)$", text, flags=re.M)
    meta["cert_chain_depth"] = max(len(pem_blocks), len(chain_lines))
    meta["cert_subjects"] = [c.strip() for c in chain_lines[:6]]
    meta["leaf_pem"] = pem_blocks[0] if pem_blocks else ""
    return meta


def _inspect_leaf_cert(pem_text: str, ossl: str) -> dict[str, Any]:
    """Parse leaf X.509 certificate key algorithm, bit strength, expiry, and CNSA 2.0 status."""
    empty: dict[str, Any] = {
        "subject": "",
        "issuer": "",
        "key_algorithm": "",
        "signature_algorithm": "",
        "not_after": "",
        "days_until_expiry": None,
        "cnsa2_status": "unknown",
    }
    if not pem_text:
        return empty
    res = subprocess.run([ossl, "x509", "-noout", "-text"], input=pem_text, text=True, capture_output=True)
    if res.returncode != 0:
        return empty
    txt = res.stdout
    subj_m = re.search(r"Subject:\s*(.+)", txt)
    iss_m = re.search(r"Issuer:\s*(.+)", txt)
    pk_m = re.search(r"Public Key Algorithm:\s*(.+)", txt)
    bits_m = re.search(r"(?:Public-Key|RSA Public-Key|ED25519|ML-DSA):\s*\((\d+)\s*bit\)", txt)
    curve_m = re.search(r"ASN1 OID:\s*(\S+)", txt)
    sig_m = re.search(r"Signature Algorithm:\s*(.+)", txt)
    na_m = re.search(r"Not After\s*:\s*(.+)", txt)

    pk = pk_m.group(1).strip() if pk_m else ""
    if curve_m:
        pk = f"{pk} ({curve_m.group(1)})"
    elif bits_m:
        pk = f"{pk} ({bits_m.group(1)}-bit)"
    sig = sig_m.group(1).strip() if sig_m else ""
    na_str = na_m.group(1).strip() if na_m else ""

    days_left: int | None = None
    if na_str:
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
            try:
                dt = datetime.strptime(" ".join(na_str.split()), fmt).replace(tzinfo=timezone.utc)
                days_left = (dt - datetime.now(timezone.utc)).days
                break
            except ValueError:
                continue

    combined = f"{pk} / {sig}".upper()
    if "ML-DSA-87" in combined or "MLDSA87" in combined:
        status = "cnsa2-approved"
    elif "ML-DSA" in combined or "SLH-DSA" in combined:
        status = "pqc-nist-non-cnsa2"
    elif "SHA1" in combined or "MD5" in combined:
        status = "broken-legacy"
    else:
        status = "quantum-vulnerable-2030"

    return {
        "subject": subj_m.group(1).strip() if subj_m else "",
        "issuer": iss_m.group(1).strip() if iss_m else "",
        "key_algorithm": pk,
        "signature_algorithm": sig,
        "not_after": na_str,
        "days_until_expiry": days_left,
        "cnsa2_status": status,
    }


def probe_endpoint(
    host: str,
    port: int = 443,
    *,
    groups: str | None = None,
    sni: str | None = None,
    timeout: float = 10.0,
    ossl: str | None = None,
) -> dict[str, Any]:
    """Measure live TLS 1.3 directional wire flights, negotiated PQC group, and CNSA 2.0 IW10 risk."""
    bin_path = ossl or find_openssl()
    info = openssl_version_info(bin_path)

    listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen_sock.bind(("127.0.0.1", 0))
    listen_sock.listen(1)
    lport = listen_sock.getsockname()[1]

    flights: list[tuple[str, int]] = []
    proxy_err: list[str] = []

    def proxy_worker() -> None:
        try:
            listen_sock.settimeout(timeout)
            cli, _ = listen_sock.accept()
            rem = socket.create_connection((host, port), timeout=timeout)
            sel = selectors.DefaultSelector()
            sel.register(cli, selectors.EVENT_READ, "c2s")
            sel.register(rem, selectors.EVENT_READ, "s2c")
            open_sides = 2
            deadline = time.monotonic() + timeout
            while open_sides > 0 and time.monotonic() < deadline:
                events = sel.select(timeout=min(2.5, max(0.1, deadline - time.monotonic())))
                if not events:
                    break
                for key, _ in events:
                    sock_obj = key.fileobj
                    direction = key.data
                    try:
                        data = sock_obj.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        sel.unregister(sock_obj)
                        open_sides -= 1
                        continue
                    if flights and flights[-1][0] == direction:
                        flights[-1] = (direction, flights[-1][1] + len(data))
                    else:
                        flights.append((direction, len(data)))
                    dst = rem if direction == "c2s" else cli
                    try:
                        dst.sendall(data)
                    except OSError:
                        sel.unregister(sock_obj)
                        open_sides -= 1
            cli.close()
            rem.close()
        except Exception as exc:
            proxy_err.append(str(exc))
        finally:
            listen_sock.close()

    t = threading.Thread(target=proxy_worker, daemon=True)
    t.start()

    req_groups = groups
    if req_groups is None and info["supports_native_pqc"]:
        req_groups = "X25519MLKEM768:MLKEM1024:X25519:P-256"

    cmd = [bin_path, "s_client", "-connect", f"127.0.0.1:{lport}", "-tls1_3", "-showcerts"]
    if sni or (host not in ("127.0.0.1", "localhost")):
        cmd += ["-servername", sni or host]
    if req_groups:
        cmd += ["-groups", req_groups]

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=timeout + 2.0)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        combined = ""
        rc = 124
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    t.join(timeout=3.0)

    c2s_flights = [n for d, n in flights if d == "c2s"]
    s2c_flights = [n for d, n in flights if d == "s2c"]
    f1 = c2s_flights[0] if c2s_flights else 0
    hrr = len(s2c_flights) >= 2 and s2c_flights[0] < 350
    f2 = max(s2c_flights) if s2c_flights else 0
    meta = _parse_sclient_metadata(combined)
    ok = (
        f1 > 0
        and f2 >= 200
        and meta["protocol"] is not None
        and meta["key_exchange_group"] not in (None, "", "<NULL>")
    )
    depth = max(1, meta["cert_chain_depth"]) if ok else 0

    # If the PQC-offered ClientHello failed (e.g. 7-byte alert or reset), test classical X25519:P-256
    # to distinguish true unreachable/TLS1.2-only hosts from PQC ClientHello middlebox intolerance.
    pqc_ch_intolerant = False
    classical_fallback_ok = False
    if not ok and groups is None and req_groups and "MLKEM" in req_groups:
        fb = probe_endpoint(host, port, groups="X25519:P-256", sni=sni, timeout=timeout, ossl=bin_path)
        classical_fallback_ok = bool(fb["ok"])
        if classical_fallback_ok:
            pqc_ch_intolerant = True
            # Preserve the fallback handshake measurements while flagging PQC ClientHello intolerance
            fb["pqc_client_hello_intolerant"] = True
            fb["initial_pqc_probe_flight2_bytes"] = f2
            fb["groups_offered"] = req_groups
            return fb

    proj_cnsa2_f2 = (CNSA2_F2_BASE_1CERT + max(0, depth - 1) * CNSA2_F2_PER_EXTRA_CERT) if depth else 0
    proj_cnsa2_segs = math.ceil(proj_cnsa2_f2 / ETH_MSS_BYTES) if proj_cnsa2_f2 else 0
    proj_cnsa2_overflow = max(0, proj_cnsa2_f2 - IW10_BYTES)
    extra_rtts = 0 if proj_cnsa2_f2 <= IW10_BYTES else (1 if proj_cnsa2_f2 <= IW10_BYTES * 3 else 2)
    leaf_cert = _inspect_leaf_cert(meta.get("leaf_pem", ""), bin_path) if ok else {}

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "endpoint": f"{host}:{port}",
        "ok": ok,
        "returncode": rc,
        "proxy_error": proxy_err[0] if proxy_err else None,
        "openssl_version": info["version"],
        "groups_offered": req_groups or "default",
        "protocol": meta["protocol"],
        "ciphersuite": meta["ciphersuite"],
        "negotiated_group": meta["key_exchange_group"],
        "is_pqc_key_exchange": meta["is_pqc_key_exchange"],
        "hello_retry_request": hrr,
        "pqc_client_hello_intolerant": pqc_ch_intolerant,
        "peer_signature_type": meta["peer_signature_type"],
        "cert_chain_depth": depth,
        "leaf_certificate": leaf_cert,
        "flight1_client_hello_bytes": f1,
        "flight1_eth_segments": math.ceil(f1 / ETH_MSS_BYTES) if f1 else 0,
        "client_hello_fragments_mtu": f1 > ETH_MSS_BYTES,
        "flight2_server_auth_bytes": f2,
        "flight2_eth_segments": math.ceil(f2 / ETH_MSS_BYTES) if f2 else 0,
        "fits_rfc6928_iw10": (0 < f2 <= IW10_BYTES) if ok else False,
        "iw10_headroom_bytes": (IW10_BYTES - f2) if ok else 0,
        "handshake_ms": round(elapsed_ms, 2),
        "cnsa2_projection": {
            "assumed_chain_depth": depth,
            "projected_server_flight2_bytes": proj_cnsa2_f2,
            "projected_eth_segments": proj_cnsa2_segs,
            "breaches_iw10": proj_cnsa2_f2 > IW10_BYTES,
            "iw10_overflow_bytes": proj_cnsa2_overflow,
            "estimated_extra_rtts": extra_rtts,
            "plants_mtc_h24_flight2_bytes": PLANTS_MTC_H24_F2_BYTES if depth else 0,
            "plants_mtc_savings_bytes": max(0, proj_cnsa2_f2 - PLANTS_MTC_H24_F2_BYTES) if depth else 0,
            "plants_mtc_fits_iw10": True if depth else False,
        },
    }


def probe_fleet(
    endpoints: list[str],
    *,
    groups: str | None = None,
    timeout: float = 10.0,
    concurrency: int = 8,
    ossl: str | None = None,
) -> list[dict[str, Any]]:
    """Concurrently probe multiple host[:port] endpoints while preserving input order."""
    if not endpoints:
        return []
    bin_path = ossl or find_openssl()

    def _one(ep: str) -> dict[str, Any]:
        ep = ep.strip()
        if ":" in ep and not ep.startswith("["):
            host, port_s = ep.rsplit(":", 1)
            port = int(port_s)
        else:
            host, port = ep, 443
        return probe_endpoint(host, port, groups=groups, timeout=timeout, ossl=bin_path)

    workers = max(1, min(concurrency, len(endpoints)))
    if workers == 1:
        return [_one(ep) for ep in endpoints]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(_one, endpoints))


def run_selftest(ossl: str | None = None) -> dict[str, Any]:
    """Spin up an ephemeral local OpenSSL CNSA 2.0 (ML-KEM-1024 + ML-DSA-87) server and probe it live."""
    bin_path = ossl or find_openssl()
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        cnf = d / "mini.cnf"
        cnf.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=zencrypt-cnsa2\n", encoding="utf-8")
        for nm in ("root", "inter", "leaf"):
            subprocess.run([bin_path, "genpkey", "-algorithm", "ML-DSA-87", "-out", str(d / f"{nm}.key")], check=True, capture_output=True)
        subprocess.run(
            [bin_path, "req", "-config", str(cnf), "-x509", "-new", "-key", str(d / "root.key"), "-days", "2",
             "-subj", "/CN=ZenCrypt-Root", "-addext", "basicConstraints=critical,CA:TRUE", "-out", str(d / "root.crt")],
            check=True, capture_output=True,
        )
        ext_ca = d / "ca.ext"
        ext_ca.write_text("basicConstraints=critical,CA:TRUE\n", encoding="utf-8")
        ext_lf = d / "lf.ext"
        ext_lf.write_text("basicConstraints=critical,CA:FALSE\n", encoding="utf-8")
        for nm, ca, ext in [("inter", "root", ext_ca), ("leaf", "inter", ext_lf)]:
            subprocess.run([bin_path, "req", "-config", str(cnf), "-new", "-key", str(d / f"{nm}.key"), "-subj", f"/CN={nm}", "-out", str(d / f"{nm}.csr")], check=True, capture_output=True)
            subprocess.run(
                [bin_path, "x509", "-req", "-in", str(d / f"{nm}.csr"), "-CA", str(d / f"{ca}.crt"), "-CAkey", str(d / f"{ca}.key"),
                 "-CAcreateserial", "-days", "2", "-extfile", str(ext), "-out", str(d / f"{nm}.crt")],
                check=True, capture_output=True,
            )
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        srv = subprocess.Popen(
            [bin_path, "s_server", "-accept", f"127.0.0.1:{port}", "-tls1_3", "-groups", "MLKEM1024", "-sigalgs", "mldsa87",
             "-cert", str(d / "leaf.crt"), "-key", str(d / "leaf.key"), "-cert_chain", str(d / "inter.crt"), "-www"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(0.35)
        try:
            return probe_endpoint("127.0.0.1", port, groups="MLKEM1024", sni=None, timeout=8.0, ossl=bin_path)
        finally:
            srv.terminate()
            srv.wait(timeout=3)
