#!/usr/bin/env python3
"""Detect library NID obfuscation rounds across PSP firmwares -> obfuscations.csv.

Operates at the library level (across PRX renames/splits such as init.prx ->
modulemgr.prx or codec.prx -> codec_0xg.prx), enforces strict temporal
acyclicity (first_seen(OLD) < first_seen(NEW)), excludes verified SHA-1
matching NIDs from NEW, and—when decrypted firmware binaries are supplied via
--fw-dir—also detects binary-verified partial obfuscations on major rounds
(e.g. sceRtc, sceWlanDrv_lib, ThreadManForKernel).
"""

import argparse
from collections import defaultdict
import difflib
import glob
import os
import sys

import prx_parser
import psp_libdoc

MAJOR_ROUNDS = {
    ("3.40", "3.50"),
    ("3.60", "3.70"),
    ("3.73", "3.80"),
    ("3.93", "3.95"),
    ("4.05", "4.20"),
    ("4.21", "5.00"),
    ("5.55", "5.70"),
    ("5.70", "6.00"),
    ("5.70", "6.10"),
    ("6.20", "6.30"),
    ("6.39", "6.60"),
}


def detect_obfuscations(fw_dir=None, xml_root="generated-xml/ByModule", csv_root="PSPLibDoc"):
    verified_matching = prx_parser.load_verified_matching_nids(csv_root)
    fw_idx = prx_parser.FirmwareIndex(prx_parser.build_fw_dir_map(fw_dir)) if fw_dir else None

    lib_vers = defaultdict(lambda: defaultdict(dict))  # lib -> ver -> nid -> (nidtype, name)
    lib_prxs = defaultdict(lambda: defaultdict(set))   # lib -> ver -> set(prx)
    nid_first_ver = {}

    filelist = (
        glob.glob(os.path.join(xml_root, "kd", "*.xml"))
        + glob.glob(os.path.join(xml_root, "vsh", "module", "*.xml"))
    )
    for path in filelist:
        for e in psp_libdoc.loadPSPLibdoc(path):
            vs = sorted(v for v in e.versions if not v.startswith("vita"))
            if not vs:
                continue
            key = (e.libraryName, e.nid)
            if key not in nid_first_ver or vs[0] < nid_first_ver[key]:
                nid_first_ver[key] = vs[0]
            for v in vs:
                lib_vers[e.libraryName][v][e.nid] = (e.nidtype, e.name)
                lib_prxs[e.libraryName][v].add(e.prx)

    transitions = []
    # First pass: detect all bulk transitions across all libraries so partial-round
    # sibling matching only trusts libraries that are genuinely bulk-obfuscating in (v1, v2).
    bulk_by_round = defaultdict(set)  # (v1, v2) -> set(lib)
    deferred_partials = []
    for lib, vmap in sorted(lib_vers.items()):
        vers = sorted(vmap)
        for v1, v2 in zip(vers, vers[1:]):
            if v2 < "2.50":
                continue

            s1 = set(vmap[v1])
            s2 = set(vmap[v2])
            raw_dis = s1 - s2
            raw_new = s2 - s1
            if not raw_dis or not raw_new:
                continue

            cand_new = {
                n for n in raw_new
                if (lib, n) not in verified_matching and nid_first_ver[(lib, n)] == v2
            }
            cand_dis = set(raw_dis)
            if not cand_dis or not cand_new:
                continue

            new_ratio = len(raw_new) / len(s2)
            dis_ratio = len(raw_dis) / len(s1)
            sha1_new_cnt = sum(1 for n in raw_new if (lib, n) in verified_matching)
            xml_sha1_new_cnt = sum(
                1 for n in raw_new
                if psp_libdoc.compute_nid(vmap[v2][n][1]) == n
            )

            is_bulk = (
                new_ratio > 0.20
                and dis_ratio > 0.20
                and (sha1_new_cnt / len(raw_new)) < 0.20
                and (xml_sha1_new_cnt / len(raw_new)) < 0.50
            )
            if lib == "mcore" and (v1, v2) in (("3.40", "4.00"), ("5.05", "5.50")):
                is_bulk = False

            prx_name = sorted(lib_prxs[lib][v2])[0]
            if is_bulk:
                if fw_idx is not None:
                    prx_pairs = prx_parser.select_prx_pairs(fw_idx, lib, v1, v2)
                    if prx_pairs:
                        prx_name = prx_pairs[0][2]
                bulk_by_round[(v1, v2)].add(lib)
                transitions.append({
                    "lib": lib,
                    "v1": v1,
                    "v2": v2,
                    "prx": prx_name,
                    "old_nids": cand_dis,
                    "new_nids": cand_new,
                    "is_bulk": True,
                })
            elif fw_idx is not None and (v1, v2) in MAJOR_ROUNDS and len(cand_dis) <= 20 and len(cand_new) <= 20:
                deferred_partials.append((lib, v1, v2, cand_dis, cand_new))

    for lib, v1, v2, cand_dis, cand_new in deferred_partials:
        prx_pairs = prx_parser.select_prx_pairs(fw_idx, lib, v1, v2)
        if not prx_pairs:
            continue
        f1, f2, bn = prx_pairs[0]
        try:
            p1 = fw_idx.get_prx(f1)
            p2 = fw_idx.get_prx(f2)
        except Exception:
            continue
        confirmed_old = set()
        confirmed_new = set()
        e1f = dict(p1.exports[lib]["funcs"])
        e2f = dict(p2.exports[lib]["funcs"])
        bulk_sibs = bulk_by_round.get((v1, v2), set())
        for o in [n for n in cand_dis if n in e1f]:
            po = p1.extract_func_profile(e1f[o])
            for n in [x for x in cand_new if x in e2f]:
                pn = p2.extract_func_profile(e2f[n])
                if po["hash_lib"] == pn["hash_lib"]:
                    confirmed_old.add(o)
                    confirmed_new.add(n)
                else:
                    sm = difflib.SequenceMatcher(None, po["tokens"], pn["tokens"], autojunk=False)
                    if sm.quick_ratio() >= 0.85 and sm.ratio() >= 0.86:
                        confirmed_old.add(o)
                        confirmed_new.add(n)
                    else:
                        # Also match when the same (o, n) pair is re-exported at identical VAs
                        # by a bulk-obfuscating sibling library in the same PRX (e.g. sceWlanDrv_driver, sceRtc_driver).
                        for sib_lib in p1.exports:
                            if sib_lib == lib or sib_lib not in bulk_sibs or sib_lib not in p2.exports:
                                continue
                            se1 = dict(p1.exports[sib_lib]["funcs"])
                            se2 = dict(p2.exports[sib_lib]["funcs"])
                            if se1.get(o) == e1f[o] and se2.get(n) == e2f[n]:
                                confirmed_old.add(o)
                                confirmed_new.add(n)
                                break
        e1v = dict(p1.exports[lib]["vars"])
        e2v = dict(p2.exports[lib]["vars"])
        ov_cands = [n for n in cand_dis if n in e1v]
        nv_cands = [n for n in cand_new if n in e2v]
        if len(ov_cands) == 1 and len(nv_cands) == 1:
            vp1 = p1.extract_var_profile(e1v[ov_cands[0]])
            vp2 = p2.extract_var_profile(e2v[nv_cands[0]])
            if vp1["seg"] == vp2["seg"] and vp1["in_file"] == vp2["in_file"]:
                confirmed_old.add(ov_cands[0])
                confirmed_new.add(nv_cands[0])
        # Require at least half of disappearing exports to match (avoids C++ single-method
        # refactor false positives like mlncmn 6.20->6.30 where 1/10 matched in 326 exports).
        if confirmed_old and confirmed_new and (len(confirmed_old) * 2 >= len(cand_dis)):
            transitions.append({
                "lib": lib,
                "v1": v1,
                "v2": v2,
                "prx": bn,
                "old_nids": confirmed_old,
                "new_nids": confirmed_new,
                "is_bulk": False,
            })

    # Post-pass survivor filter: if a NEW NID in round i survives unchanged through
    # a later bulk obfuscation round of the same library, it was a newly added
    # non-obfuscated export (e.g. InitForKernel:040C934B, scePower_driver:469989AD,
    # sceOpenPSID_driver:8546569E, sceSyscon_driver x5), not an obfuscated NID.
    by_lib = defaultdict(list)
    for tr in transitions:
        by_lib[tr["lib"]].append(tr)
    for lib, trs in by_lib.items():
        trs.sort(key=lambda x: (x["v1"], x["v2"]))
        for i, tr in enumerate(trs):
            later_bulk = [t for t in trs[i + 1:] if t["is_bulk"]]
            if not later_bulk:
                continue
            survivors = {
                n for n in tr["new_nids"]
                if any(n in lib_vers[lib][lt["v1"]] and n in lib_vers[lib][lt["v2"]] for lt in later_bulk)
            }
            if survivors:
                tr["new_nids"] -= survivors
    transitions = [tr for tr in transitions if tr["old_nids"] and tr["new_nids"]]

    if fw_idx is not None:
        fw_idx.clear_cache()
    return transitions


def main():
    ap = argparse.ArgumentParser(description="Detect PSP library NID obfuscation rounds.")
    ap.add_argument(
        "--fw-dir",
        default="../original-psp-fw-decrypted",
        help="Path to decrypted PSP firmware directory (for binary-verified partial rounds).",
    )
    ap.add_argument(
        "-o", "--output",
        default=None,
        help="Output CSV path (defaults to stdout).",
    )
    args = ap.parse_args()
    fw_dir = args.fw_dir if args.fw_dir and os.path.isdir(args.fw_dir) else None

    transitions = detect_obfuscations(fw_dir=fw_dir)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for tr in sorted(transitions, key=lambda x: (x["prx"], x["lib"], x["v1"], x["v2"])):
            for nid in sorted(tr["new_nids"]):
                out.write(f"{tr['prx']},{tr['lib']},{tr['v1']},{tr['v2']},NEW,{nid}\n")
            for nid in sorted(tr["old_nids"]):
                out.write(f"{tr['prx']},{tr['lib']},{tr['v1']},{tr['v2']},OLD,{nid}\n")
    finally:
        if args.output:
            out.close()


if __name__ == "__main__":
    main()
