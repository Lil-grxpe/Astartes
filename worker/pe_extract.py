#!/usr/bin/env python3
"""Extraction statique d'un PE : overlay, signatures embarquées, LZMA/XZ/7z,
Authenticode (osslsigncode/openssl si présents). Stdlib uniquement.

Usage: pe_extract.py <input> <out_dir> <report.json> [max_extract_mb]
Le rapport est toujours écrit (JSON) même en cas d'échec partiel : chaque
tentative est journalisée honnêtement (succès, erreur, ou « non reconnue »).
"""
import hashlib
import json
import lzma
import mmap
import os
import shutil
import struct
import subprocess
import sys

MAGICS = {
    "ole_msi": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    "zip": b"PK\x03\x04",
    "7z": b"7z\xbc\xaf\x27\x1c",
    "xz": b"\xfd7zXZ\x00",
    "cab": b"MSCF",
    "rar": b"Rar!\x1a\x07",
    "gzip": b"\x1f\x8b",
}
KNOWN_OUTPUT_MAGICS = {
    "ole_msi": MAGICS["ole_msi"],
    "zip": MAGICS["zip"],
    "cab": MAGICS["cab"],
    "pe_mz": b"MZ",
    "7z": MAGICS["7z"],
    "xz": MAGICS["xz"],
}


def sha256_stream(path, limit=None):
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
            if limit is not None and total >= limit:
                break
    return h.hexdigest()


def find_all(mm, magic, cap=20):
    out = []
    start = 0
    while len(out) < cap:
        idx = mm.find(magic, start)
        if idx < 0:
            break
        out.append(idx)
        start = idx + 1
    return out


def parse_pe(mm, size):
    info = {"is_pe": False}
    if size < 0x40 or mm[:2] != b"MZ":
        return info
    peoff = struct.unpack_from("<I", mm, 0x3C)[0]
    if peoff + 24 > size or mm[peoff:peoff + 4] != b"PE\x00\x00":
        return info
    machine, nsec, _ts, _sym, _nsym, optsize, _chars = struct.unpack_from("<HHIIIHH", mm, peoff + 4)
    opt = peoff + 24
    magic = struct.unpack_from("<H", mm, opt)[0]
    is64 = magic == 0x20B
    cert_dir_off = opt + (112 if is64 else 96) + 4 * 8
    cert_rva, cert_size = (0, 0)
    if cert_dir_off + 8 <= opt + optsize:
        cert_rva, cert_size = struct.unpack_from("<II", mm, cert_dir_off)
    sec_base = opt + optsize
    sections_end = 0
    sections = []
    for i in range(nsec):
        o = sec_base + i * 40
        if o + 40 > size:
            break
        name = mm[o:o + 8].split(b"\x00")[0].decode("utf-8", "replace")
        vsize, _vaddr, rawsize, rawptr = struct.unpack_from("<IIII", mm, o + 8)
        sections.append({"name": name, "raw_ptr": rawptr, "raw_size": rawsize, "virtual_size": vsize})
        sections_end = max(sections_end, rawptr + rawsize)
    cert = None
    if cert_rva and cert_size >= 8 and cert_rva < size:
        dw_length, w_rev, w_type = struct.unpack_from("<IHH", mm, cert_rva)
        cert = {"offset": cert_rva, "size": cert_size, "dw_length": dw_length,
                "w_revision": w_rev, "w_type": w_type, "end": cert_rva + cert_size}
    overlay_end = cert_rva if cert else size
    info.update({
        "is_pe": True,
        "machine": hex(machine),
        "is64": is64,
        "sections": sections,
        "sections_end": sections_end,
        "overlay": {"offset": sections_end, "size": max(0, overlay_end - sections_end)},
        "certificate_table": cert,
    })
    return info


def authenticode_report(path, mm, cert, attempts):
    if not cert:
        return {"present": False, "note": "Aucune table de certificats (DataDirectory[4] vide) : PE non signé."}
    report = {"present": True, "offset": cert["offset"], "size": cert["size"], "w_type": cert["w_type"]}
    pkcs7 = bytes(mm[cert["offset"] + 8:cert["end"]])
    report["pkcs7_sha256"] = hashlib.sha256(pkcs7).hexdigest()
    signcode = shutil.which("osslsigncode")
    if signcode:
        try:
            proc = subprocess.run([signcode, "verify", "-in", path], capture_output=True, text=True, timeout=120)
            summary = (proc.stdout + proc.stderr).strip().splitlines()[:12]
            report["verification"] = {
                "tool": "osslsigncode verify",
                "exit_code": proc.returncode,
                "verified": proc.returncode == 0,
                "output_tail": "\n".join(summary)[:2000],
            }
            attempts.append({"method": "osslsigncode_verify", "result": "ok" if proc.returncode == 0 else "failed",
                             "detail": f"exit={proc.returncode}"})
        except Exception as exc:  # noqa: BLE001
            report["verification"] = {"tool": "osslsigncode verify", "error": str(exc)}
    else:
        report["verification"] = "osslsigncode absent de l'image worker : signature non vérifiée cryptographiquement."
        attempts.append({"method": "osslsigncode_verify", "result": "unavailable", "detail": "osslsigncode not in image"})
    openssl = shutil.which("openssl")
    signers = []
    if openssl and pkcs7:
        try:
            proc = subprocess.run([openssl, "pkcs7", "-inform", "DER", "-print_certs"],
                                  input=pkcs7, capture_output=True, timeout=60)
            if proc.returncode == 0:
                current = {}
                for line in proc.stdout.decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    if line.startswith("subject="):
                        if current:
                            signers.append(current)
                        current = {"subject": line[len("subject="):]}
                    elif line.startswith("issuer="):
                        current["issuer"] = line[len("issuer="):]
                if current:
                    signers.append(current)
        except Exception as exc:  # noqa: BLE001
            attempts.append({"method": "openssl_pkcs7_parse", "result": "failed", "detail": str(exc)[:300]})
    report["signers"] = signers[:8]
    return report


def try_decompress(snippet_supplier, make_decompressor, out_path, max_out):
    """Alimente le décompresseur par morceaux ; retourne (ok, n_out, head, err)."""
    head = b""
    total = 0
    try:
        # La création du décompresseur peut lever (LZMAError sur filtres/props
        # invalides, ex. wrar561.exe) : elle doit être dans le try.
        dec = make_decompressor()
        with open(out_path, "wb") as out:
            for chunk in snippet_supplier():
                piece = dec.decompress(chunk, max_length=1024 * 1024)
                while piece:
                    if total == 0:
                        head = piece[:1048576]
                    out.write(piece)
                    total += len(piece)
                    if total > max_out:
                        return False, total, head, "max_extract exceeded"
                    if dec.needs_input:
                        break
                    piece = dec.decompress(b"", max_length=1024 * 1024)
                if dec.eof:
                    break
    except Exception as exc:  # noqa: BLE001
        return False, total, head, str(exc)[:200]
    return True, total, head, ""


def chunk_reader(mm, start, chunk=1024 * 1024, max_chunks=64):
    pos = start
    for _ in range(max_chunks):
        if pos >= len(mm):
            break
        piece = bytes(mm[pos:pos + chunk])
        pos += len(piece)
        yield piece
        if not piece:
            break


def plausible_head(head):
    if len(head) < 4096:
        return False
    for magic in KNOWN_OUTPUT_MAGICS.values():
        if head.startswith(magic):
            return True
    return False


def main():
    if len(sys.argv) < 4:
        print("usage: pe_extract.py <input> <out_dir> <report.json> [max_extract_mb]", file=sys.stderr)
        return 2
    in_path, out_dir, report_path = sys.argv[1], sys.argv[2], sys.argv[3]
    max_extract = int(sys.argv[4]) * 1024 * 1024 if len(sys.argv) > 4 else 1024 * 1024 * 1024
    os.makedirs(out_dir, exist_ok=True)
    size = os.path.getsize(in_path)
    attempts = []
    extracted = []
    written = 0

    with open(in_path, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        pe = parse_pe(mm, size)
        overlay_off = pe.get("overlay", {}).get("offset", 0) if pe.get("is_pe") else 0
        overlay_size = pe.get("overlay", {}).get("size", size) if pe.get("is_pe") else size

        signatures = {}
        for name, magic in MAGICS.items():
            signatures[name] = find_all(mm, magic, cap=20)

        def register_output(kind_name, out_path, method, offset):
            nonlocal written
            try:
                sz = os.path.getsize(out_path)
                if sz == 0:
                    os.remove(out_path)
                    return False
                sha = sha256_stream(out_path)
                extracted.append({"name": os.path.basename(out_path), "path": out_path, "size": sz,
                                  "sha256": sha, "kind": kind_name, "method": method, "offset": offset})
                written += sz
                return True
            except OSError:
                return False

        def attempt_decompress(label, offset, make_dec, out_name):
            nonlocal written
            if written >= max_extract:
                attempts.append({"method": label, "offset": offset, "result": "skipped", "detail": "max_extract atteint"})
                return False
            out_path = os.path.join(out_dir, out_name)
            ok, total, head, err = try_decompress(
                lambda: chunk_reader(mm, offset), make_dec, out_path, max_extract - written)
            if ok and plausible_head(head):
                attempts.append({"method": label, "offset": offset, "result": "ok",
                                 "detail": f"{total} octets décompressés, tête={head[:8].hex()}"})
                return register_output(label, out_path, label, offset)
            if os.path.exists(out_path):
                os.remove(out_path)
            attempts.append({"method": label, "offset": offset, "result": "failed",
                             "detail": err or f"sortie non plausible ({total} octets, tête={head[:8].hex()})"})
            return False

        # 1) 7z natif si l'installeur est reconnu comme archive par 7-Zip.
        exe7z = shutil.which("7z") or shutil.which("7zz")
        if exe7z:
            try:
                listing = subprocess.run([exe7z, "l", "-slt", in_path], capture_output=True, text=True, timeout=180)
                interest = [ln.split("=", 1)[1].strip() for ln in listing.stdout.splitlines()
                            if ln.startswith("Path = ") and ln.split("=", 1)[1].strip().lower().endswith(
                                (".msi", ".cab", ".zip", ".7z", ".exe", ".dll"))
                            and os.path.abspath(ln.split("=", 1)[1].strip()) != os.path.abspath(in_path)]
                if interest:
                    dest = os.path.join(out_dir, "sevenzip")
                    os.makedirs(dest, exist_ok=True)
                    proc = subprocess.run([exe7z, "x", "-y", f"-o{dest}", in_path],
                                          capture_output=True, text=True, timeout=600)
                    produced = []
                    if proc.returncode == 0:
                        for root, _dirs, files in os.walk(dest):
                            for fn in files:
                                produced.append(os.path.join(root, fn))
                    attempts.append({"method": "7z_extract", "result": "ok" if produced else "failed",
                                     "detail": f"{len(produced)} fichier(s) via 7z (cibles: {interest[:5]})"})
                    for fp in produced:
                        if written >= max_extract:
                            break
                        register_output("7z_archive_member", fp, "7z_extract", overlay_off)
                else:
                    attempts.append({"method": "7z_probe", "result": "not_an_archive",
                                     "detail": "7z ne reconnaît pas de membre MSI/CAB/ZIP/EXE/DLL dans ce fichier"})
            except Exception as exc:  # noqa: BLE001
                attempts.append({"method": "7z_probe", "result": "failed", "detail": str(exc)[:300]})
        else:
            attempts.append({"method": "7z_probe", "result": "unavailable", "detail": "7z absent de l'image worker"})

        # 2) Flux XZ aux offsets signés \xfd7zXZ.
        for off in signatures["xz"][:5]:
            if attempt_decompress("xz_stream", off, lambda: lzma.LZMADecompressor(format=lzma.FORMAT_XZ),
                                  f"xz_at_{off}.out"):
                break

        # 3) LZMA « alone » : début d'overlay + candidats à en-tête plausible
        #    (props<=224, dict_size borné, usize inconnu ou plausible).
        alone_candidates = []
        scan_end = min(overlay_off + 1024 * 1024, size - 13)
        pos = overlay_off
        while pos < scan_end and len(alone_candidates) < 40:
            if mm[pos] <= 224:
                ds = struct.unpack_from("<I", mm, pos + 1)[0]
                if 4096 <= ds <= (1 << 30):
                    us = struct.unpack_from("<Q", mm, pos + 5)[0]
                    if us == 0xFFFFFFFFFFFFFFFF or 1024 * 1024 <= us < 8 * 1024 * 1024 * 1024:
                        alone_candidates.append(pos)
            pos += 1
        if overlay_off not in alone_candidates:
            alone_candidates.insert(0, overlay_off)
        for off in alone_candidates[:12]:
            if attempt_decompress("lzma_alone", off, lambda: lzma.LZMADecompressor(format=lzma.FORMAT_ALONE),
                                  f"lzma_alone_at_{off}.out"):
                break

        # 4) LZMA1/LZMA2 bruts au début d'overlay (payload d'installeur type
        #    Advanced Installer : pas d'en-tête « alone »).
        first_byte = mm[overlay_off] if overlay_size > 0 else 0
        raw_combos = []
        if first_byte <= 224:
            lc = first_byte % 9
            rest = first_byte // 9
            raw_combos.append((lc, rest % 5, rest // 5))
        raw_combos += [(3, 0, 2)]
        seen = set()
        for (lc, lp, pb) in raw_combos:
            if (lc, lp, pb) in seen:
                continue
            seen.add((lc, lp, pb))
            for ds in (1 << 26, 1 << 23):
                ok = attempt_decompress(
                    "lzma1_raw", overlay_off,
                    (lambda lc=lc, lp=lp, pb=pb, ds=ds: lzma.LZMADecompressor(
                        format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": ds, "lc": lc, "lp": lp, "pb": pb}])),
                    f"lzma1_raw_at_{overlay_off}.out")
                if ok:
                    break
            if extracted and any(e["method"] == "lzma1_raw" for e in extracted):
                break
        attempt_decompress(
            "lzma2_raw", overlay_off,
            lambda: lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                                          filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 26}]),
            f"lzma2_raw_at_{overlay_off}.out")

        # 5) Carve des conteneurs signés (ZIP/OLE/7z) de l'offset jusqu'à la fin
        #    de l'overlay (la table de certificats Authenticode est exclue),
        #    borné par max_extract. Puis extraction interne si 7z/zip accepte.
        cert = pe.get("certificate_table") if pe.get("is_pe") else None
        overlay_end = cert["offset"] if isinstance(cert, dict) and cert.get("offset") else size
        for name in ("zip", "ole_msi", "7z"):
            for off in signatures[name][:3]:
                if off >= overlay_end:
                    continue
                remaining = overlay_end - off
                if remaining > max_extract - written or remaining <= 0:
                    continue
                dest = os.path.join(out_dir, f"carve_{name}_at_{off}.bin")
                with open(dest, "wb") as out:
                    pos = off
                    while pos < overlay_end:
                        piece = bytes(mm[pos:pos + 1024 * 1024])
                        if not piece:
                            break
                        out.write(piece)
                        pos += len(piece)
                if register_output(f"carve_{name}", dest, f"carve_{name}", off):
                    attempts.append({"method": f"carve_{name}", "offset": off, "result": "ok",
                                     "detail": f"conteneur copié tel quel ({remaining} octets)"})
                    # Tenter d'extraire le conteneur carvé (7z/zip) dans un sous-dossier.
                    if exe7z:
                        member_dir = os.path.join(out_dir, f"carve_{name}_{off}_members")
                        os.makedirs(member_dir, exist_ok=True)
                        try:
                            proc = subprocess.run([exe7z, "x", "-y", f"-o{member_dir}", dest],
                                                  capture_output=True, text=True, timeout=300)
                            members = []
                            for root, _dirs, files in os.walk(member_dir):
                                for fn in files:
                                    members.append(os.path.join(root, fn))
                            attempts.append({"method": f"extract_carved_{name}", "offset": off,
                                             "result": "ok" if proc.returncode == 0 and members else "failed",
                                             "detail": f"{len(members)} membre(s) via 7z"})
                            for fp in members[:50]:
                                if written >= max_extract:
                                    break
                                register_output(f"{name}_member", fp, f"extract_carved_{name}", off)
                        except Exception as exc:  # noqa: BLE001
                            attempts.append({"method": f"extract_carved_{name}", "offset": off,
                                             "result": "failed", "detail": str(exc)[:200]})
                    break

        auth = authenticode_report(in_path, mm, cert, attempts)
        mm.close()

    report = {
        "file": {"size": size, "sha256": sha256_stream(in_path)},
        "pe": pe,
        "authenticode": auth,
        "signatures_in_file": signatures,
        "attempts": attempts,
        "extracted": extracted,
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(json.dumps({"extracted": len(extracted), "attempts": len(attempts)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
