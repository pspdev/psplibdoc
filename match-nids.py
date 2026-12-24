#!/usr/bin/env python3
"""Match obfuscated PSP library NIDs across firmware transitions -> obfuscation_pairs.csv.

Pure stdlib Python (no prxtool/objdump/Levenshtein required). Uses:
- Relocation-normalized MIPS instruction tokens (0x700000A0 & 0x700000A1)
- 1-hop internal callee signatures for thin wrappers
- Bottom-up topological resolution of imported library NIDs
- Cross-module caller witnesses across all PRXs in both firmwares
- .rodata string literals, C++ vtable slots, and anchored .text address order
- Monotonic address-order tie-breaking for byte-identical stubs
- Hungarian maximum-weight assignment with rejection threshold
- Exported variable matching and multi-model consensus deduplication

Usage:
  Full corpus:
    ./match-nids.py --fw-dir ../original-psp-fw-decrypted -o obfuscation_pairs.csv
  Single PRX pair:
    ./match-nids.py 6.20 6.30 path/to/620/ata.prx path/to/630/ata.prx
"""

import argparse
import bisect
from collections import Counter, defaultdict, deque
import difflib
import glob
import math
import os
import sys
import time

import prx_parser
import psp_libdoc


def _token_dice(c1, c2):
    t1 = sum(c1.values())
    t2 = sum(c2.values())
    if t1 == 0 or t2 == 0:
        return 0.0
    inter = 0
    if len(c1) > len(c2):
        c1, c2 = c2, c1
    for k, v in c1.items():
        v2 = c2.get(k)
        if v2:
            inter += v if v < v2 else v2
    return (2.0 * inter) / (t1 + t2)


def _monotonic_anchors(anchors):
    if not anchors:
        return []
    by_x = {}
    for x, y in anchors:
        by_x[x] = y
    pts = sorted(by_x.items())
    n = len(pts)
    dp = [1] * n
    prev = [-1] * n
    for i in range(n):
        yi = pts[i][1]
        for j in range(i):
            if pts[j][1] < yi and dp[j] + 1 > dp[i]:
                dp[i] = dp[j] + 1
                prev[i] = j
    best = max(range(n), key=lambda i: dp[i])
    seq = []
    while best != -1:
        seq.append(pts[best])
        best = prev[best]
    seq.reverse()
    return seq


def hungarian_max(score_matrix):
    n = len(score_matrix)
    m = len(score_matrix[0]) if n else 0
    if n == 0 or m == 0:
        return []
    transposed = False
    if n > m:
        score_matrix = [[score_matrix[i][j] for i in range(n)] for j in range(m)]
        n, m = m, n
        transposed = True

    max_v = max(max(row) for row in score_matrix)
    u = [0.0] * (n + 1)
    v = [0.0] * (m + 1)
    p = [0] * (m + 1)
    way = [0] * (m + 1)

    for i in range(1, n + 1):
        p[0] = i
        j0 = 0
        minv = [float("inf")] * (m + 1)
        used = [False] * (m + 1)
        while True:
            used[j0] = True
            i0 = p[j0]
            row_i0 = score_matrix[i0 - 1]
            delta = float("inf")
            j1 = 0
            ui0 = u[i0]
            for j in range(1, m + 1):
                if not used[j]:
                    cur = (max_v - row_i0[j - 1]) - ui0 - v[j]
                    if cur < minv[j]:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta:
                        delta = minv[j]
                        j1 = j
            for j in range(m + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break

    res = []
    for j in range(1, m + 1):
        if p[j] > 0:
            if transposed:
                res.append((j - 1, p[j] - 1))
            else:
                res.append((p[j] - 1, j - 1))
    return res


def collect_caller_witnesses(fw_idx, v1, v2, target_lib, old_nids_set, new_nids_set, max_callers=60):
    fw_idx.ensure_version(v1)
    fw_idx.ensure_version(v2)
    imps1 = dict(fw_idx.imports_idx[v1].get(target_lib, ()))
    imps2 = dict(fw_idx.imports_idx[v2].get(target_lib, ()))
    common_rels = sorted(set(imps1) & set(imps2))

    votes = defaultdict(int)
    prx_voters = defaultdict(set)

    for rel in common_rels[:max_callers]:
        try:
            prx1 = fw_idx.get_prx(imps1[rel])
            prx2 = fw_idx.get_prx(imps2[rel])
        except Exception:
            continue
        cfuncs1 = prx1.get_caller_funcs_for(target_lib)
        cfuncs2 = prx2.get_caller_funcs_for(target_lib)
        if not cfuncs1 or not cfuncs2:
            continue

        by_h1 = defaultdict(list)
        by_h2 = defaultdict(list)
        for prof, tnids in cfuncs1:
            by_h1[prof["hash_lib"]].append((prof, tnids))
        for prof, tnids in cfuncs2:
            by_h2[prof["hash_lib"]].append((prof, tnids))

        matched_pairs = []
        rem1 = []
        rem2 = []
        used2 = set()
        for h, l1 in by_h1.items():
            l2 = by_h2.get(h)
            if l2 and len(l1) == 1 and len(l2) == 1:
                matched_pairs.append((l1[0], l2[0]))
                used2.add(l2[0][0]["va"])
            elif l2 and len(l1) == len(l2) and len(l1) <= 4:
                for a, b in zip(l1, l2):
                    matched_pairs.append((a, b))
                    used2.add(b[0]["va"])
            else:
                rem1.extend(l1)
        for item in cfuncs2:
            if item[0]["va"] not in used2:
                rem2.append(item)

        if rem1 and rem2 and len(rem1) * len(rem2) <= 25000:
            by_cc2 = defaultdict(list)
            for item2 in rem2:
                by_cc2[len(item2[1])].append(item2)
            used_r2 = set()
            for prof1, tn1 in rem1:
                cands = [it for it in by_cc2.get(len(tn1), ()) if it[0]["va"] not in used_r2]
                if not cands:
                    continue
                best, second = (0.0, None), 0.0
                t1 = prof1["tokens"]
                l1 = len(t1)
                for it2 in cands:
                    t2 = it2[0]["tokens"]
                    l2 = len(t2)
                    if min(l1, l2) / max(l1, l2) < 0.75:
                        continue
                    sm = difflib.SequenceMatcher(None, t1, t2, autojunk=False)
                    if sm.quick_ratio() < 0.85:
                        continue
                    r = sm.ratio()
                    if r > best[0]:
                        second = best[0]
                        best = (r, it2)
                    elif r > second:
                        second = r
                if best[1] is not None and best[0] >= 0.88 and (best[0] - second) >= 0.04:
                    matched_pairs.append(((prof1, tn1), best[1]))
                    used_r2.add(best[1][0]["va"])

        for (_, n1s), (_, n2s) in matched_pairs:
            if len(n1s) == len(n2s):
                for o_nid, n_nid in zip(n1s, n2s):
                    if o_nid in old_nids_set and n_nid in new_nids_set:
                        votes[(o_nid, n_nid)] += 1
                        prx_voters[(o_nid, n_nid)].add(rel)

    return votes, prx_voters


def match_variables(prx1, prx2, lib, old_allowed, new_allowed, func_matched, shared_func_nids):
    v1 = prx1.exports[lib]["vars"]
    v2 = prx2.exports[lib]["vars"]
    s1 = {n: va for n, va in v1}
    s2 = {n: va for n, va in v2}
    shared = set(s1) & set(s2)

    old_v = sorted([(va, n) for n, va in v1 if n in old_allowed and n not in shared])
    new_v = sorted([(va, n) for n, va in v2 if n in new_allowed and n not in shared])
    if not old_v or not new_v:
        return {}, {}

    if len(old_v) == 1 and len(new_v) == 1:
        return {old_v[0][1]: new_v[0][1]}, {old_v[0][1]: 2.0}

    fva1_to_id = {}
    for n, va in prx1.exports[lib]["funcs"]:
        if n in shared_func_nids:
            fva1_to_id[va] = f"S:{n}"
        elif n in func_matched:
            fva1_to_id[va] = f"M:{func_matched[n]}"
    fva2_to_id = {}
    for n, va in prx2.exports[lib]["funcs"]:
        if n in shared_func_nids:
            fva2_to_id[va] = f"S:{n}"
        else:
            fva2_to_id[va] = f"M:{n}"

    vp1 = {}
    for _, n in old_v:
        p = prx1.extract_var_profile(s1[n])
        sigs = set()
        for fva in p["ref_fvas"]:
            if fva in fva1_to_id:
                sigs.add(fva1_to_id[fva])
            else:
                sigs.add("H:" + prx1.extract_func_profile(fva)["hash_lib"][:12])
        p["ref_sigs"] = sigs
        vp1[n] = p

    vp2 = {}
    for _, n in new_v:
        p = prx2.extract_var_profile(s2[n])
        sigs = set()
        for fva in p["ref_fvas"]:
            if fva in fva2_to_id:
                sigs.add(fva2_to_id[fva])
            else:
                sigs.add("H:" + prx2.extract_func_profile(fva)["hash_lib"][:12])
        p["ref_sigs"] = sigs
        vp2[n] = p

    R, C = len(old_v), len(new_v)
    scores = [[0.0] * C for _ in range(R)]
    for i, (_, o) in enumerate(old_v):
        p1 = vp1[o]
        r1 = i / max(R - 1, 1)
        for j, (_, n) in enumerate(new_v):
            p2 = vp2[n]
            r2 = j / max(C - 1, 1)
            sc = 0.0
            if p1["seg"] == p2["seg"]:
                sc += 0.30
            if p1["in_file"] == p2["in_file"]:
                sc += 0.15
                if p1["init_bytes"] and p1["init_bytes"] == p2["init_bytes"] and any(p1["init_bytes"]):
                    sc += 0.45
            if p1["ref_sigs"] and p2["ref_sigs"]:
                inter = len(p1["ref_sigs"] & p2["ref_sigs"])
                if inter:
                    sc += 1.50 * inter / max(len(p1["ref_sigs"]), len(p2["ref_sigs"]))
            sc += 0.50 * math.exp(-abs(r1 - r2) / 0.15)
            scores[i][j] = sc

    REJECT_FLOOR = 0.65
    padded = [row + [REJECT_FLOOR] * R for row in scores]
    assignment = hungarian_max(padded)
    res, rsc = {}, {}
    for i, j in assignment:
        if j < C and scores[i][j] >= REJECT_FLOOR:
            res[old_v[i][1]] = new_v[j][1]
            rsc[old_v[i][1]] = scores[i][j]
    return res, rsc


def match_prx_pair(prx1, prx2, lib, old_allowed, new_allowed, votes, prx_voters, resolved_callees):
    exp1_f = prx1.exports[lib]["funcs"]
    exp2_f = prx2.exports[lib]["funcs"]
    nids1 = {n: va for n, va in exp1_f}
    nids2 = {n: va for n, va in exp2_f}
    shared_nids = set(nids1) & set(nids2)

    old_nids = [n for n, _ in exp1_f if n in old_allowed and n not in shared_nids]
    new_nids = [n for n, _ in exp2_f if n in new_allowed and n not in shared_nids]

    sorted1 = sorted(exp1_f, key=lambda x: (x[1], x[0]))
    sorted2 = sorted(exp2_f, key=lambda x: (x[1], x[0]))
    rank1 = {n: i for i, (n, _) in enumerate(sorted1)}
    rank2 = {n: i for i, (n, _) in enumerate(sorted2)}

    prof1 = {n: prx1.extract_func_profile(va) for n, va in exp1_f}
    prof2 = {n: prx2.extract_func_profile(va) for n, va in exp2_f}
    for p in prof1.values():
        prx1.enrich_wrapper_callees(p)
    for p in prof2.values():
        prx2.enrich_wrapper_callees(p)

    bag1 = {n: Counter(prof1[n]["tokens"]) for n in old_nids}
    bag2 = {n: Counter(prof2[n]["tokens"]) for n in new_nids}

    votes_by_old = defaultdict(list)
    votes_by_new = defaultdict(list)
    for (o, n), c in votes.items():
        if o in nids1 and n in nids2:
            votes_by_old[o].append((c, len(prx_voters[(o, n)]), n))
            votes_by_new[n].append((c, len(prx_voters[(o, n)]), o))
    for k in votes_by_old:
        votes_by_old[k].sort(reverse=True)
    for k in votes_by_new:
        votes_by_new[k].sort(reverse=True)

    matched = {}
    match_scores = {}
    used_new = set()
    order_anchors = [(rank1[n], rank2[n]) for n in shared_nids]

    # Stage 1a: Strong unambiguous caller witnesses
    for o in old_nids:
        vl = votes_by_old.get(o)
        if not vl:
            continue
        top_c, _top_p, n = vl[0]
        if n in used_new:
            continue
        rv = votes_by_new[n]
        if rv[0][2] != o:
            continue
        o_clear = (len(vl) == 1) or (top_c >= 2 * vl[1][0] and top_c >= 2)
        n_clear = (len(rv) == 1) or (top_c >= 2 * rv[1][0] and top_c >= 2)
        if not (o_clear and n_clear):
            continue
        p1, p2 = prof1[o], prof2[n]
        if p1["imp_libs"] == p2["imp_libs"] or _token_dice(bag1[o], bag2[n]) >= 0.45:
            matched[o] = n
            match_scores[o] = 3.0 + 0.1 * min(top_c, 10)
            used_new.add(n)
            order_anchors.append((rank1[o], rank2[n]))

    # Stage 1b: Unique exact normalized-code hash matches
    h1_map = defaultdict(list)
    h2_map = defaultdict(list)
    for o in old_nids:
        if o not in matched:
            h1_map[prof1[o]["hash_lib"]].append(o)
    for n in new_nids:
        if n not in used_new:
            h2_map[prof2[n]["hash_lib"]].append(n)

    for h, ol in h1_map.items():
        nl = h2_map.get(h)
        if nl and len(ol) == 1 and len(nl) == 1:
            o, n = ol[0], nl[0]
            if len(prof1[o]["tokens"]) >= 5 or prof1[o]["imp_libs"] or prof1[o]["strings"]:
                if o in votes_by_old and votes_by_old[o][0][2] != n and votes_by_old[o][0][0] >= 2:
                    continue
                if n in votes_by_new and votes_by_new[n][0][2] != o and votes_by_new[n][0][0] >= 2:
                    continue
                matched[o] = n
                match_scores[o] = 2.5
                used_new.add(n)
                order_anchors.append((rank1[o], rank2[n]))

    # Stage 2: Anchored order + multi-signal optimal assignment
    rem_old = [o for o in old_nids if o not in matched]
    rem_new = [n for n in new_nids if n not in used_new]

    order_anchors.sort()
    mono_anchors = _monotonic_anchors(order_anchors)
    N1 = max(len(sorted1) - 1, 1)
    N2 = max(len(sorted2) - 1, 1)

    def expected_rank2(r1):
        if not mono_anchors:
            return r1 * (N2 / N1)
        xs = [a[0] for a in mono_anchors]
        idx = bisect.bisect_left(xs, r1)
        if idx == 0:
            a0, b0 = mono_anchors[0]
            return max(0.0, b0 - (a0 - r1))
        if idx >= len(mono_anchors):
            a0, b0 = mono_anchors[-1]
            return min(float(N2), b0 + (r1 - a0))
        a0, b0 = mono_anchors[idx - 1]
        a1, b1 = mono_anchors[idx]
        if a1 == a0:
            return float(b0)
        return b0 + (b1 - b0) * ((r1 - a0) / (a1 - a0))

    if rem_old and rem_new:
        R, C = len(rem_old), len(rem_new)
        exp_r2 = [expected_rank2(rank1[o]) for o in rem_old]
        scores = [[0.0] * C for _ in range(R)]

        for i, o in enumerate(rem_old):
            p1 = prof1[o]
            b1 = bag1[o]
            t1 = p1["tokens"]
            l1 = len(t1)
            il1 = p1["imp_libs"]
            ic1 = p1["imp_calls"]
            st1 = p1["strings"]
            vt1 = p1["vtable_slots"]
            cs1 = p1["callee_sigs"]
            er2 = exp_r2[i]

            fast_scores = []
            for j, n in enumerate(rem_new):
                p2 = prof2[n]
                l2 = len(p2["tokens"])
                sz_ratio = min(l1, l2) / max(l1, l2) if max(l1, l2) else 1.0
                dice = _token_dice(b1, bag2[n])
                w_votes = votes.get((o, n), 0)
                fast = dice + (2.0 if w_votes else 0.0) + (0.3 if il1 and il1 == p2["imp_libs"] else 0.0)
                fast_scores.append((fast, j, dice, sz_ratio, w_votes))

            top_idx = (
                {x[1] for x in sorted(fast_scores, reverse=True)[:25]}
                if C > 40
                else set(range(C))
            )

            row = scores[i]
            for _, j, dice, sz_ratio, w_votes in fast_scores:
                n = rem_new[j]
                p2 = prof2[n]
                if j in top_idx and sz_ratio >= 0.25:
                    if p1["hash_lib"] == p2["hash_lib"]:
                        code_sim = 1.0
                    else:
                        sm = difflib.SequenceMatcher(None, t1, p2["tokens"], autojunk=False)
                        code_sim = sm.ratio() if sm.quick_ratio() >= 0.25 else dice
                else:
                    code_sim = dice * 0.85

                il2 = p2["imp_libs"]
                if il1 or il2:
                    if il1 == il2:
                        imp_bonus = 0.60
                    else:
                        sm_imp = difflib.SequenceMatcher(None, il1, il2, autojunk=False).ratio()
                        imp_bonus = 0.60 * sm_imp - (0.50 if l1 <= 20 and l2 <= 20 else 0.20) * (1.0 - sm_imp)
                else:
                    imp_bonus = 0.0

                resolved_bonus = 0.0
                if ic1 and p2["imp_calls"]:
                    r_ic1 = [(lb, resolved_callees.get((lb, nid), nid)) for lb, nid in ic1]
                    if r_ic1 == p2["imp_calls"]:
                        resolved_bonus = 0.95 * sz_ratio
                    else:
                        s_r1 = set(r_ic1)
                        s_r2 = set(p2["imp_calls"])
                        if s_r1 & s_r2:
                            resolved_bonus = 0.70 * sz_ratio * len(s_r1 & s_r2) / max(len(s_r1), len(s_r2))

                callee_bonus = 0.0
                cs2 = p2["callee_sigs"]
                if cs1 and cs2:
                    if cs1 == cs2:
                        callee_bonus = 0.85
                    elif [x[1] for x in cs1] == [x[1] for x in cs2] and [x[2] for x in cs1] == [x[2] for x in cs2]:
                        callee_bonus = 0.35

                str_bonus = 0.0
                if st1 and p2["strings"]:
                    inter = len(st1 & p2["strings"])
                    if inter:
                        str_bonus = 0.50 * inter / max(len(st1), len(p2["strings"]))

                vt_bonus = 0.35 if (vt1 and p2["vtable_slots"] and (vt1 & p2["vtable_slots"])) else 0.0

                r_diff = abs(rank2[n] - er2)
                order_bonus = 0.45 * math.exp(-r_diff / max(4.0, 0.03 * N2))
                witness_bonus = (1.2 + 0.3 * min(w_votes, 5)) if w_votes > 0 else 0.0

                row[j] = (
                    1.0 * code_sim
                    + imp_bonus
                    + resolved_bonus
                    + callee_bonus
                    + str_bonus
                    + vt_bonus
                    + order_bonus
                    + witness_bonus
                )

        REJECT_FLOOR = 0.55
        padded = [row + [REJECT_FLOOR] * R for row in scores]
        assignment = hungarian_max(padded)
        stage2_pairs = []
        for i, j in assignment:
            if j < C and scores[i][j] >= REJECT_FLOOR:
                stage2_pairs.append((rem_old[i], rem_new[j], scores[i][j]))

        ident_groups = defaultdict(list)
        for o, n, sc in stage2_pairs:
            if prof1[o]["hash_lib"] == prof2[n]["hash_lib"] and o not in votes_by_old and n not in votes_by_new:
                ident_groups[prof1[o]["hash_lib"]].append((o, n, sc))
            else:
                matched[o] = n
                match_scores[o] = sc
                used_new.add(n)

        for _h, grp in ident_groups.items():
            if len(grp) > 1:
                olds_sorted = sorted([o for o, _, _ in grp], key=lambda x: rank1[x])
                news_sorted = sorted([n for _, n, _ in grp], key=lambda x: rank2[x])
                avg_sc = sum(sc for _, _, sc in grp) / len(grp)
                for o, n in zip(olds_sorted, news_sorted):
                    matched[o] = n
                    match_scores[o] = avg_sc
                    used_new.add(n)
            else:
                o, n, sc = grp[0]
                matched[o] = n
                match_scores[o] = sc
                used_new.add(n)

    var_matched, var_scores = match_variables(
        prx1, prx2, lib, old_allowed, new_allowed, matched, shared_nids
    )
    return matched, var_matched, match_scores, var_scores


def topo_sort_libs(libs_in_round, fw_idx, v2):
    fw_idx.ensure_version(v2)
    lib_set = set(libs_in_round)
    deps = defaultdict(set)
    rdeps = defaultdict(set)
    for lib in libs_in_round:
        for _, full in fw_idx.exports_idx[v2].get(lib, ())[:2]:
            try:
                prx = prx_parser.PrxBinary(full, parse_relocs=False)
            except Exception:
                continue
            for ilib in prx.imports_by_lib:
                if ilib in lib_set and ilib != lib:
                    deps[lib].add(ilib)
                    rdeps[ilib].add(lib)

    indeg = {lib: len(deps[lib]) for lib in libs_in_round}
    q = deque(sorted(lib for lib, d in indeg.items() if d == 0))
    order = []
    seen = set()
    while q:
        u = q.popleft()
        order.append(u)
        seen.add(u)
        for v in sorted(rdeps[u]):
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)
    for lib in sorted(libs_in_round):
        if lib not in seen:
            order.append(lib)
    return order


def load_first_seen_versions(xml_root="generated-xml/ByModule"):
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
    return nid_first_ver


def run_full_corpus(fw_dir, obf_csv, out_path, quiet=False):
    t0 = time.time()
    fw_idx = prx_parser.FirmwareIndex(prx_parser.build_fw_dir_map(fw_dir))
    nid_first_ver = load_first_seen_versions()

    by_vp = defaultdict(lambda: defaultdict(lambda: {"OLD": set(), "NEW": set()}))
    with open(obf_csv, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            _mod, lib, v1, v2, typ, nid = line.split(",")
            by_vp[(v1, v2)][lib][typ].add(nid)

    all_pairs = {}
    used_old_global = set()

    for (v1, v2) in sorted(by_vp.keys()):
        t_vp = time.time()
        libs_map = by_vp[(v1, v2)]
        order = topo_sort_libs(list(libs_map.keys()), fw_idx, v2)
        resolved_callees = {}
        vp_f, vp_v = 0, 0

        for lib in order:
            old_nids = libs_map[lib]["OLD"]
            new_nids = libs_map[lib]["NEW"]
            if not old_nids or not new_nids:
                continue
            prx_pairs = prx_parser.select_prx_pairs(fw_idx, lib, v1, v2)
            if not prx_pairs:
                continue

            votes, prx_voters = collect_caller_witnesses(
                fw_idx, v1, v2, lib, old_nids, new_nids
            )
            pair_votes_f = defaultdict(list)
            pair_votes_v = defaultdict(list)

            for f1, f2, _bn in prx_pairs:
                try:
                    p1 = fw_idx.get_prx(f1)
                    p2 = fw_idx.get_prx(f2)
                except Exception:
                    continue
                if lib not in p1.exports or lib not in p2.exports:
                    continue
                fm, vm, fsc, vsc = match_prx_pair(
                    p1, p2, lib, old_nids, new_nids, votes, prx_voters, resolved_callees
                )
                for o, n in fm.items():
                    pair_votes_f[(o, n)].append(fsc.get(o, 1.0))
                for o, n in vm.items():
                    pair_votes_v[(o, n)].append(vsc.get(o, 1.0))

            def resolve(pv_dict, kind):
                ranked = sorted(
                    pv_dict.items(),
                    key=lambda kv: (len(kv[1]), sum(kv[1]) / len(kv[1])),
                    reverse=True,
                )
                cnt = 0
                used_o, used_n = set(), set()
                for (o, n), scs in ranked:
                    if o in used_o or n in used_n:
                        continue
                    if (lib, n) in all_pairs or (lib, o) in used_old_global:
                        continue
                    if nid_first_ver.get((lib, o), "9.99") >= nid_first_ver.get((lib, n), "0.00"):
                        continue
                    used_o.add(o)
                    used_n.add(n)
                    all_pairs[(lib, n)] = (o, v1, v2, kind)
                    used_old_global.add((lib, o))
                    resolved_callees[(lib, o)] = n
                    cnt += 1
                return cnt

            vp_f += resolve(pair_votes_f, "fun")
            vp_v += resolve(pair_votes_v, "var")

        fw_idx.clear_cache()
        if not quiet:
            print(
                f"  {v1}->{v2}: {len(libs_map):3d} libs | funcs={vp_f:5d} vars={vp_v:3d} ({time.time() - t_vp:.1f}s)",
                file=sys.stderr,
                flush=True,
            )

    pair_items = sorted(
        all_pairs.items(),
        key=lambda kv: (kv[0][0], kv[1][1], kv[1][2], kv[1][0], kv[0][1]),
    )
    out = open(out_path, "w") if out_path else sys.stdout
    try:
        for (lib, new_nid), (old_nid, _v1, _v2, _kind) in pair_items:
            out.write(f"{lib}_{old_nid},{lib}_{new_nid}\n")
    finally:
        if out_path:
            out.close()
    if not quiet:
        print(f"Wrote {len(pair_items)} pairs in {time.time() - t0:.1f}s", file=sys.stderr)


def run_single_pair(ver1, ver2, mod1, mod2, obf_csv):
    by_lib = defaultdict(lambda: {"OLD": set(), "NEW": set()})
    with open(obf_csv, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            _mod, lib, v1, v2, typ, nid = line.split(",")
            if v1 == ver1 and v2 == ver2:
                by_lib[lib][typ].add(nid)

    p1 = prx_parser.PrxBinary(mod1)
    p2 = prx_parser.PrxBinary(mod2)
    for lib in sorted(set(p1.exports) & set(p2.exports)):
        if lib == "<syslib>" or lib not in by_lib:
            continue
        fm, vm, _, _ = match_prx_pair(
            p1, p2, lib, by_lib[lib]["OLD"], by_lib[lib]["NEW"],
            defaultdict(int), defaultdict(set), {}
        )
        for o, n in sorted(fm.items()):
            print(f"{lib}_{o},{lib}_{n}")
        for o, n in sorted(vm.items()):
            print(f"{lib}_{o},{lib}_{n}")


def main():
    # Support legacy 4-arg single-pair invocation: ./match-nids.py v1 v2 mod1.prx mod2.prx
    if len(sys.argv) == 5 and not any(a.startswith("-") for a in sys.argv[1:]):
        run_single_pair(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], "obfuscations.csv")
        return

    ap = argparse.ArgumentParser(description="Match obfuscated PSP NIDs across firmwares.")
    ap.add_argument(
        "--fw-dir",
        default="../original-psp-fw-decrypted",
        help="Path to decrypted PSP firmware directory.",
    )
    ap.add_argument(
        "--obfuscations",
        default="obfuscations.csv",
        help="Path to obfuscations.csv.",
    )
    ap.add_argument(
        "-o", "--output",
        default=None,
        help="Output CSV path (defaults to stdout).",
    )
    ap.add_argument("-q", "--quiet", action="store_true", help="Suppress progress output.")
    args = ap.parse_args()
    run_full_corpus(args.fw_dir, args.obfuscations, args.output, quiet=args.quiet)


if __name__ == "__main__":
    main()
