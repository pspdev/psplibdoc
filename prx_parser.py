"""Pure-Python PSP PRX binary parser and firmware indexer.

Supports both pre-3.50 (section-header / 0x700000A0 relocations) and stripped
>=3.50 PRXs (program-header / 0x700000A0 & compressed 0x700000A1 relocations),
stub islands embedded inside .text (e.g. vshmain.prx >=3.95), exported
functions & variables, import stubs, .rodata strings, and C++ vtable slots.
"""

import bisect
from collections import defaultdict
import csv
import glob
import hashlib
import os
import struct

import psp_libdoc

PT_LOAD = 1
PT_PRXRELOC = 0x700000A0
PT_PRXRELOC2 = 0x700000A1
SHT_PRXRELOC = 0x700000A0
SHT_REL = 9

R_MIPS_32 = 2
R_MIPS_26 = 4
R_MIPS_HI16 = 5
R_MIPS_LO16 = 6
R_MIPS_X_J26 = 100
R_MIPS_X_JAL26 = 101
R_MIPS_X_HI16 = 102


def sext16(x):
    return x - 0x10000 if (x & 0x8000) else x


def build_fw_dir_map(base):
    """Map firmware version string (e.g. '6.60') -> list of firmware dirs.

    Standard (non-Go, v2 over v1) directories come first, followed by Go dirs
    so hardware-specific modules like *_05g.prx are also indexed.
    """
    fw_dirs = defaultdict(list)
    if not base or not os.path.isdir(base):
        return {}
    for d in sorted(os.listdir(base)):
        if any(tag in d for tag in ("TTa", "TTb", "QAF")):
            continue
        num = ""
        for ch in d:
            if ch.isdigit():
                num += ch
            else:
                break
        if len(num) != 3:
            continue
        ver = f"{num[0]}.{num[1:]}"
        fw_dirs[ver].append(os.path.join(base, d))
    for ver in fw_dirs:
        fw_dirs[ver].sort(
            key=lambda p: (
                1 if "go" in os.path.basename(p) else 0,
                1 if "v1" in os.path.basename(p) else 0,
                p,
            )
        )
    return dict(fw_dirs)


def load_verified_matching_nids(csv_root="PSPLibDoc"):
    """Load verified SHA-1 matching (lib, nid) pairs from PSPLibDoc/*.csv."""
    verified = set()
    patterns = [
        os.path.join(csv_root, "kd", "*.csv"),
        os.path.join(csv_root, "vsh", "module", "*.csv"),
    ]
    for pat in patterns:
        for path in glob.glob(pat):
            with open(path, "r") as f:
                for row in csv.reader(f):
                    if len(row) < 5:
                        continue
                    lib, _, nid, name, src = row[0], row[1], row[2], row[3], row[4]
                    if src == "matching" and psp_libdoc.compute_nid(name) == nid:
                        verified.add((lib, nid))
    return verified


class PrxBinary:
    __slots__ = (
        "path", "data", "segs", "base0", "mi_va",
        "ent_top", "ent_end", "stub_top", "stub_end",
        "exports", "stub_map", "stub_ranges", "imports_by_lib",
        "relocs", "reloc_targets", "code_end",
        "func_starts", "vtable_slots", "_prof_cache", "_caller_cache",
    )

    def __init__(self, path, parse_relocs=True):
        self.path = path
        with open(path, "rb") as f:
            data = f.read()
        self.data = data
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ValueError(f"Not an ELF/PRX binary: {path}")

        e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 42)

        phdrs = []
        segs = []
        for i in range(e_phnum):
            p = struct.unpack_from("<8I", data, e_phoff + i * e_phentsize)
            phdrs.append(p)
            if p[0] == PT_LOAD:
                segs.append({
                    "offset": p[1], "vaddr": p[2], "paddr": p[3],
                    "filesz": p[4], "memsz": p[5], "flags": p[6],
                })
        if not segs:
            raise ValueError(f"No PT_LOAD segment in {path}")
        self.segs = segs
        s0 = segs[0]
        base0 = s0["offset"]
        self.base0 = base0
        mi_va = (s0["paddr"] & 0x7FFFFFFF) - base0
        self.mi_va = mi_va

        self.ent_top, self.ent_end, self.stub_top, self.stub_end = struct.unpack_from(
            "<4I", data, base0 + mi_va + 0x24
        )

        # Parse exports (.lib.ent)
        self.exports = {}
        va = self.ent_top
        while va < self.ent_end and base0 + va + 16 <= len(data):
            name_p, _ver, _attr, elen, vcount, fcount, table = struct.unpack_from(
                "<IHHBBHI", data, base0 + va
            )
            if elen == 0:
                break
            lname = self._cstr(name_p) if name_p else "<syslib>"
            total = fcount + vcount
            if base0 + table + 8 * total <= len(data):
                nids = [struct.unpack_from("<I", data, base0 + table + 4 * i)[0] for i in range(total)]
                addrs = [struct.unpack_from("<I", data, base0 + table + 4 * (total + i))[0] for i in range(total)]
                self.exports[lname] = {
                    "funcs": [(f"{nids[i]:08X}", addrs[i]) for i in range(fcount)],
                    "vars": [(f"{nids[fcount + i]:08X}", addrs[fcount + i]) for i in range(vcount)],
                }
            va += elen * 4

        # Parse imports (.lib.stub)
        self.stub_map = {}
        self.stub_ranges = []
        self.imports_by_lib = defaultdict(list)
        va = self.stub_top
        while va < self.stub_end and base0 + va + 20 <= len(data):
            name_p, _ver, _attr, ln, _vcount, fcount, nidt, stubt = struct.unpack_from(
                "<IHHBBHII", data, base0 + va
            )
            if ln == 0:
                break
            lname = self._cstr(name_p) if name_p else "?"
            if fcount > 0 and base0 + nidt + 4 * fcount <= len(data):
                self.stub_ranges.append((stubt, stubt + 8 * fcount))
                for i in range(fcount):
                    nid = struct.unpack_from("<I", data, base0 + nidt + 4 * i)[0]
                    sva = stubt + 8 * i
                    nid_hex = f"{nid:08X}"
                    self.stub_map[sva] = (lname, nid_hex)
                    self.imports_by_lib[lname].append((nid_hex, sva))
            va += ln * 4
        self.stub_ranges.sort()

        self.code_end = min(
            x for x in (self.ent_top, self.stub_top, self.mi_va, s0["filesz"]) if x > 0
        )

        self.relocs = {}
        self.reloc_targets = {}
        self.vtable_slots = defaultdict(set)
        self.func_starts = []
        self._prof_cache = {}
        self._caller_cache = {}
        if parse_relocs:
            self._parse_relocs(phdrs, e_shoff, e_shentsize, e_shnum)

    def _cstr(self, va):
        pos = self.base0 + va
        end = self.data.find(b"\0", pos, pos + 128)
        if end == -1:
            end = pos + 128
        return self.data[pos:end].decode("ascii", "replace")

    def read_cstr_if_printable(self, addrbase, target_va):
        if addrbase != 0:
            return None
        s0 = self.segs[0]
        if target_va < self.code_end or target_va >= s0["filesz"]:
            return None
        pos = self.base0 + target_va
        end = self.data.find(b"\0", pos, min(pos + 96, self.base0 + s0["filesz"]))
        if end == -1 or end - pos < 4:
            return None
        raw = self.data[pos:end]
        if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
            return raw.decode("ascii")
        return None

    def word0(self, va):
        return struct.unpack_from("<I", self.data, self.base0 + va)[0]

    def _parse_relocs(self, phdrs, e_shoff, e_shentsize, e_shnum):
        data = self.data
        segs = self.segs
        raw_relocs = []

        has_ph_reloc = False
        for idx, p in enumerate(phdrs):
            p_type, p_offset, _, _, p_filesz = p[0], p[1], p[2], p[3], p[4]
            if p_type == PT_PRXRELOC:
                has_ph_reloc = True
                for i in range(0, p_filesz, 8):
                    ofs, info = struct.unpack_from("<II", data, p_offset + i)
                    raw_relocs.append(((info >> 8) & 0xFF, ofs, info & 0xFF, (info >> 16) & 0xFF, None))
            elif p_type == PT_PRXRELOC2:
                has_ph_reloc = True
                raw_relocs.extend(self._decode_type2(data[p_offset:p_offset + p_filesz], idx))

        if not has_ph_reloc and e_shnum > 0:
            for i in range(e_shnum):
                sh = struct.unpack_from("<10I", data, e_shoff + i * e_shentsize)
                sh_type, sh_offset, sh_size = sh[1], sh[4], sh[5]
                if sh_type in (SHT_PRXRELOC, SHT_REL):
                    for j in range(0, sh_size, 8):
                        ofs, info = struct.unpack_from("<II", data, sh_offset + j)
                        raw_relocs.append(((info >> 8) & 0xFF, ofs, info & 0xFF, (info >> 16) & 0xFF, None))

        pending_hi = []
        r32_in_rodata = []
        s0_filesz = segs[0]["filesz"]
        n_segs = len(segs)

        for ofsbase, ofs, rtype, addrbase, addend in raw_relocs:
            if ofsbase != 0 or addrbase >= n_segs or ofs + 4 > s0_filesz:
                continue
            self.relocs[ofs] = (rtype, addrbase, addend)
            w = self.word0(ofs)
            if rtype in (R_MIPS_26, R_MIPS_X_J26, R_MIPS_X_JAL26):
                target = segs[addrbase]["vaddr"] + ((w & 0x03FFFFFF) << 2)
                self.reloc_targets[ofs] = (addrbase, target)
            elif rtype == R_MIPS_32:
                target = segs[addrbase]["vaddr"] + w
                self.reloc_targets[ofs] = (addrbase, target)
                if addrbase == 0 and ofs >= self.code_end and target < self.code_end and (target & 3) == 0:
                    r32_in_rodata.append((ofs, target))
            elif rtype == R_MIPS_X_HI16 and addend is not None:
                target = segs[addrbase]["vaddr"] + (((w & 0xFFFF) << 16) + sext16(addend))
                self.reloc_targets[ofs] = (addrbase, target)
            elif rtype == R_MIPS_HI16:
                pending_hi.append((ofs, addrbase, w & 0xFFFF))
            elif rtype == R_MIPS_LO16:
                lo = sext16(w & 0xFFFF)
                if pending_hi:
                    for h_ofs, h_ab, hi in pending_hi:
                        if h_ab == addrbase:
                            target = segs[addrbase]["vaddr"] + ((hi << 16) + lo)
                            self.reloc_targets[h_ofs] = (addrbase, target)
                            self.reloc_targets[ofs] = (addrbase, target)
                    pending_hi = [x for x in pending_hi if x[1] != addrbase]

        if r32_in_rodata:
            r32_in_rodata.sort()
            run = [r32_in_rodata[0]]
            for item in r32_in_rodata[1:]:
                if item[0] == run[-1][0] + 4:
                    run.append(item)
                else:
                    if len(run) >= 3:
                        rlen = len(run)
                        for slot_i, (_, tva) in enumerate(run):
                            self.vtable_slots[tva].add((rlen, slot_i))
                    run = [item]
            if len(run) >= 3:
                rlen = len(run)
                for slot_i, (_, tva) in enumerate(run):
                    self.vtable_slots[tva].add((rlen, slot_i))

    def _decode_type2(self, buf, ph_idx):
        out = []
        if len(buf) < 6:
            return out
        part1s = buf[2]
        part2s = buf[3]
        block1s = buf[4]
        block1 = buf[4:4 + block1s]
        b2_off = 4 + block1s
        if b2_off >= len(buf):
            return out
        block2s = buf[b2_off]
        block2 = buf[b2_off:b2_off + block2s]
        pos = b2_off + block2s
        end = len(buf)

        nbits = 1
        while (1 << nbits) < ph_idx:
            nbits += 1

        offset = 0
        ofsbase = 0
        addend = 0
        lastpart2 = block2s

        p1_mask = (1 << part1s) - 1
        nb_mask = (1 << nbits) - 1
        p2_mask = (1 << part2s) - 1
        shift_all = part1s + part2s + nbits

        while pos + 2 <= end:
            cmd = buf[pos] | (buf[pos + 1] << 8)
            pos += 2
            temp1 = cmd & p1_mask
            if temp1 >= block1s:
                break
            part1 = block1[temp1]
            if (part1 & 1) == 0:
                ofsbase = (cmd >> part1s) & nb_mask
                p1_sz = part1 & 6
                if p1_sz == 0:
                    offset = cmd >> (part1s + nbits)
                elif p1_sz == 4:
                    if pos + 4 > end:
                        break
                    offset = struct.unpack_from("<I", buf, pos)[0]
                    pos += 4
                else:
                    break
            else:
                addrbase = (cmd >> part1s) & nb_mask
                temp2 = (cmd >> (part1s + nbits)) & p2_mask
                if temp2 >= block2s:
                    break
                part2 = block2[temp2]

                p1_sz = part1 & 6
                if p1_sz == 0:
                    delta = cmd
                    if delta & 0x8000:
                        delta = (delta - 0x10000) >> shift_all
                    else:
                        delta >>= shift_all
                    offset = (offset + delta) & 0xFFFFFFFF
                elif p1_sz == 2:
                    if pos + 2 > end:
                        break
                    hi = cmd
                    if hi & 0x8000:
                        hi = (hi - 0x10000) >> shift_all
                    else:
                        hi >>= shift_all
                    lo = buf[pos] | (buf[pos + 1] << 8)
                    pos += 2
                    offset = (offset + ((hi << 16) | lo)) & 0xFFFFFFFF
                elif p1_sz == 4:
                    if pos + 4 > end:
                        break
                    offset = struct.unpack_from("<I", buf, pos)[0]
                    pos += 4
                else:
                    break

                a_mode = part1 & 0x38
                if a_mode == 0x00:
                    addend = 0
                elif a_mode == 0x08:
                    if lastpart2 != 0x04:
                        addend = 0
                elif a_mode == 0x10:
                    if pos + 2 > end:
                        break
                    addend = buf[pos] | (buf[pos + 1] << 8)
                    pos += 2
                else:
                    break

                lastpart2 = part2
                if part2 == 0:
                    continue
                elif part2 == 2:
                    rtype = R_MIPS_32
                elif part2 == 3:
                    rtype = R_MIPS_26
                elif part2 == 6:
                    rtype = R_MIPS_X_J26
                elif part2 == 7:
                    rtype = R_MIPS_X_JAL26
                elif part2 == 4:
                    rtype = R_MIPS_X_HI16
                elif part2 in (1, 5):
                    rtype = R_MIPS_LO16
                else:
                    break
                out.append((ofsbase, offset, rtype, addrbase, addend if rtype == R_MIPS_X_HI16 else None))
        return out

    def in_stub_range(self, va):
        for a, b in self.stub_ranges:
            if a <= va < b:
                return True
            if a > va:
                break
        return False

    def build_function_bounds(self):
        if self.func_starts:
            return
        starts = set()
        for lib_info in self.exports.values():
            for _, va in lib_info["funcs"]:
                if va < self.code_end and not self.in_stub_range(va) and (va & 3) == 0:
                    starts.add(va)
        for ofs, (rtype, ab, _) in self.relocs.items():
            if ab != 0 or ofs not in self.reloc_targets:
                continue
            _, tva = self.reloc_targets[ofs]
            if tva >= self.code_end or (tva & 3) != 0 or self.in_stub_range(tva):
                continue
            if rtype in (R_MIPS_X_JAL26, R_MIPS_32):
                starts.add(tva)
            elif rtype == R_MIPS_26:
                if (self.word0(ofs) >> 26) == 3:
                    starts.add(tva)
        starts.add(0)
        for a, b in self.stub_ranges:
            if b < self.code_end and not self.in_stub_range(b):
                starts.add(b)
        self.func_starts = sorted(starts)

    def get_func_end(self, start_va):
        self.build_function_bounds()
        idx = bisect.bisect_right(self.func_starts, start_va)
        end = self.func_starts[idx] if idx < len(self.func_starts) else self.code_end
        for a, b in self.stub_ranges:
            if start_va < a < end:
                end = a
                break
        while end > start_va + 8 and self.word0(end - 4) == 0 and self.word0(end - 8) != 0x03E00008:
            if (end - 4) in self.relocs:
                break
            prev_w = self.word0(end - 8)
            op = prev_w >> 26
            if op in (1, 2, 3, 4, 5, 6, 7, 0x11, 0x14, 0x15, 0x16, 0x17) or (op == 0 and (prev_w & 0x3F) in (8, 9)):
                break
            end -= 4
        return end

    def extract_func_profile(self, start_va):
        cached = self._prof_cache.get(start_va)
        if cached is not None:
            return cached

        if start_va in self.stub_map:
            lib, nid = self.stub_map[start_va]
            prof = {
                "va": start_va,
                "size": 8,
                "is_stub_reexport": True,
                "tokens": [("STUB_REEXPORT", lib)],
                "imp_libs": (lib,),
                "imp_calls": [(lib, nid)],
                "strings": frozenset(),
                "int_callees": [],
                "hash_lib": hashlib.sha1(f"REEXP:{lib}".encode()).hexdigest(),
                "vtable_slots": frozenset(self.vtable_slots.get(start_va, ())),
                "callee_sigs": (),
                "enriched": False,
            }
            self._prof_cache[start_va] = prof
            return prof

        if start_va >= self.code_end or (start_va & 3) != 0:
            prof = {
                "va": start_va,
                "size": 4,
                "is_stub_reexport": False,
                "tokens": [("NONCODE", start_va & 0xF)],
                "imp_libs": (),
                "imp_calls": [],
                "strings": frozenset(),
                "int_callees": [],
                "hash_lib": hashlib.sha1(b"NONCODE").hexdigest(),
                "vtable_slots": frozenset(),
                "callee_sigs": (),
                "enriched": True,
            }
            self._prof_cache[start_va] = prof
            return prof

        end_va = self.get_func_end(start_va)
        tokens = []
        imp_libs = []
        imp_calls = []
        strings = set()
        int_callees = []

        for va in range(start_va, end_va, 4):
            w = self.word0(va)
            rel = self.relocs.get(va)
            if rel is not None:
                rtype, ab, _ = rel
                op = w >> 26
                if rtype in (R_MIPS_26, R_MIPS_X_J26, R_MIPS_X_JAL26):
                    tgt = self.reloc_targets.get(va)
                    if tgt and tgt[0] == 0 and tgt[1] in self.stub_map:
                        ilib, inid = self.stub_map[tgt[1]]
                        imp_libs.append(ilib)
                        imp_calls.append((ilib, inid))
                        tokens.append(("IMP", op, ilib))
                    else:
                        if tgt and tgt[0] == 0:
                            int_callees.append(tgt[1])
                        tokens.append(("INT", op))
                elif rtype in (R_MIPS_HI16, R_MIPS_X_HI16, R_MIPS_LO16):
                    tokens.append(("REL", ab, w & 0xFFFF0000))
                    if rtype in (R_MIPS_HI16, R_MIPS_X_HI16) and va in self.reloc_targets:
                        tab, tva = self.reloc_targets[va]
                        s = self.read_cstr_if_printable(tab, tva)
                        if s:
                            strings.add(s)
                else:
                    tokens.append(("REL_OTHER", ab, rtype))
            else:
                op = w >> 26
                if op in (4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or (op == 1 and ((w >> 16) & 0x1F) in (0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13)):
                    tgt = va + 4 + (sext16(w & 0xFFFF) << 2)
                    if tgt < start_va or tgt >= end_va:
                        tokens.append(("BR_OUT", w & 0xFFFF0000))
                    else:
                        tokens.append(w)
                else:
                    tokens.append(w)

        h_lib = hashlib.sha1(repr((tokens, sorted(strings))).encode()).hexdigest()
        prof = {
            "va": start_va,
            "size": end_va - start_va,
            "is_stub_reexport": False,
            "tokens": tokens,
            "imp_libs": tuple(imp_libs),
            "imp_calls": imp_calls,
            "strings": frozenset(strings),
            "int_callees": int_callees,
            "hash_lib": h_lib,
            "vtable_slots": frozenset(self.vtable_slots.get(start_va, ())),
            "callee_sigs": (),
            "enriched": False,
        }
        self._prof_cache[start_va] = prof
        return prof

    def enrich_wrapper_callees(self, prof):
        if prof["enriched"]:
            return
        prof["enriched"] = True
        if prof["size"] > 80 or not prof["int_callees"] or len(prof["int_callees"]) > 3:
            return
        sigs = []
        extra_strs = set(prof["strings"])
        for cva in prof["int_callees"]:
            if cva >= self.code_end or self.in_stub_range(cva) or cva == prof["va"]:
                continue
            cp = self.extract_func_profile(cva)
            sigs.append((cp["hash_lib"], cp["imp_libs"], cp["size"]))
            extra_strs.update(cp["strings"])
        if sigs:
            prof["callee_sigs"] = tuple(sigs)
            prof["strings"] = frozenset(extra_strs)
            prof["hash_lib"] = hashlib.sha1(
                repr((prof["tokens"], sorted(prof["strings"]), prof["callee_sigs"])).encode()
            ).hexdigest()

    def get_caller_funcs_for(self, target_lib):
        cached = self._caller_cache.get(target_lib)
        if cached is not None:
            return cached
        target_stubs = {sva: nid for nid, sva in self.imports_by_lib.get(target_lib, ())}
        if not target_stubs:
            self._caller_cache[target_lib] = []
            return []
        callsites = []
        for ofs, (rtype, ab, _) in self.relocs.items():
            if ab == 0 and rtype in (R_MIPS_26, R_MIPS_X_J26, R_MIPS_X_JAL26):
                tgt = self.reloc_targets.get(ofs)
                if tgt and tgt[0] == 0 and tgt[1] in target_stubs:
                    callsites.append(ofs)
        if not callsites:
            self._caller_cache[target_lib] = []
            return []
        self.build_function_bounds()
        fvas = set()
        for cs in callsites:
            idx = bisect.bisect_right(self.func_starts, cs) - 1
            if idx >= 0:
                fvas.add(self.func_starts[idx])
        out = []
        for fva in sorted(fvas):
            prof = self.extract_func_profile(fva)
            tnids = [nid for lib, nid in prof["imp_calls"] if lib == target_lib]
            if tnids:
                out.append((prof, tnids))
        self._caller_cache[target_lib] = out
        return out

    def extract_var_profile(self, va):
        seg_idx = -1
        init_bytes = b""
        for i, s in enumerate(self.segs):
            if s["vaddr"] <= va < s["vaddr"] + s["memsz"]:
                seg_idx = i
                rel = va - s["vaddr"]
                if rel < s["filesz"]:
                    n = min(16, s["filesz"] - rel)
                    init_bytes = self.data[s["offset"] + rel:s["offset"] + rel + n]
                break
        self.build_function_bounds()
        ref_funcs = set()
        for ofs, (_ab, tva) in self.reloc_targets.items():
            if tva == va and ofs < self.code_end:
                idx = bisect.bisect_right(self.func_starts, ofs) - 1
                if idx >= 0:
                    ref_funcs.add(self.func_starts[idx])
        return {
            "va": va,
            "seg": seg_idx,
            "in_file": len(init_bytes) > 0,
            "init_bytes": init_bytes,
            "ref_fvas": ref_funcs,
        }


class FirmwareIndex:
    """Header-level PRX export/import index per firmware version with reloc cache."""

    def __init__(self, fw_dirs):
        self.fw_dirs = fw_dirs
        self.ver_indexed = set()
        self.exports_idx = defaultdict(lambda: defaultdict(list))
        self.imports_idx = defaultdict(lambda: defaultdict(list))
        self.all_prxs = defaultdict(dict)
        self._prx_cache = {}

    def ensure_version(self, ver):
        if ver in self.ver_indexed:
            return
        self.ver_indexed.add(ver)
        dirs = self.fw_dirs.get(ver, ())
        seen_rel = set()
        for fdir in dirs:
            for sub in ("F0/kd", "F0/vsh/module"):
                pdir = os.path.join(fdir, sub)
                if not os.path.isdir(pdir):
                    continue
                for fn in sorted(os.listdir(pdir)):
                    if not fn.endswith(".prx"):
                        continue
                    rel = f"{sub}/{fn}"
                    if rel in seen_rel:
                        continue
                    full = os.path.join(pdir, fn)
                    try:
                        prx = PrxBinary(full, parse_relocs=False)
                    except Exception:
                        continue
                    seen_rel.add(rel)
                    self.all_prxs[ver][rel] = full
                    for lib in prx.exports:
                        if lib != "<syslib>":
                            self.exports_idx[ver][lib].append((rel, full))
                    for lib in prx.imports_by_lib:
                        self.imports_idx[ver][lib].append((rel, full))

    def get_prx(self, full_path):
        prx = self._prx_cache.get(full_path)
        if prx is None:
            prx = PrxBinary(full_path, parse_relocs=True)
            self._prx_cache[full_path] = prx
        return prx

    def clear_cache(self):
        self._prx_cache.clear()


def select_prx_pairs(fw_idx, lib, v1, v2):
    """Select up to 3 representative (prx1_path, prx2_path, mod_name) pairs for (lib, v1, v2)."""
    fw_idx.ensure_version(v1)
    fw_idx.ensure_version(v2)
    e1 = fw_idx.exports_idx[v1].get(lib, [])
    e2 = fw_idx.exports_idx[v2].get(lib, [])
    if not e1 or not e2:
        return []

    def prx_priority(rel):
        bn = os.path.basename(rel)
        pen = 0
        if "mini" in bn:
            pen += 10
        if bn == "popsman.prx" and lib in ("sceAudio", "sceAudio_driver"):
            pen += 20
        if "_01g" in bn:
            pen -= 3
        elif "_02g" in bn:
            pen -= 2
        elif "_03g" in bn or "_04g" in bn or "_05g" in bn:
            pen -= 1
        return (pen, bn)

    d1 = {rel: full for rel, full in e1}
    d2 = {rel: full for rel, full in e2}
    common = sorted(set(d1) & set(d2), key=prx_priority)
    pairs = [(d1[r], d2[r], os.path.basename(r)) for r in common]

    if not pairs:
        s1 = sorted(e1, key=lambda x: prx_priority(x[0]))
        s2 = sorted(e2, key=lambda x: prx_priority(x[0]))
        for (_r1, f1), (r2, f2) in zip(s1[:2], s2[:2]):
            pairs.append((f1, f2, os.path.basename(r2)))
        if len(s1) == 1 and len(s2) > 1:
            pairs = [(s1[0][1], f2, os.path.basename(r2)) for r2, f2 in s2[:2]]
        elif len(s2) == 1 and len(s1) > 1:
            pairs = [(f1, s2[0][1], os.path.basename(s2[0][0])) for _r1, f1 in s1[:2]]

    if len(pairs) > 1:
        sized = []
        for f1, f2, bn in pairs:
            try:
                c1 = len(fw_idx.get_prx(f1).exports[lib]["funcs"])
                c2 = len(fw_idx.get_prx(f2).exports[lib]["funcs"])
                sized.append((max(c1, c2), f1, f2, bn))
            except Exception:
                pass
        if sized:
            mx = max(x[0] for x in sized)
            pairs = [(f1, f2, bn) for c, f1, f2, bn in sized if c >= 0.7 * mx]

    return pairs[:3]
