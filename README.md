# PSPLibDoc
An attempt to document symbols of PSP modules across all firmwares.\
Page with the current NID status for each library can be found [here](https://pspdev.github.io/psplibdoc/).
<br>
 
## Usage
### How to contribute
Just edit the CSV files in PSPLibDoc/ and submit a pull request.
There is one CSV file per PRX file (module) and the columns are:
- library name
- fun/var (function or variable export)
- NID
- name
- source of the NID: "matching" is reserved for names whose hash actually matches the NID; otherwise it can be any indication where or why that name was guessed.

By convention, unknown names will be specified as `<library>_<NID>` (eg `LoadCoreForKernel_4440853B`).

You can also update the CSV files using the psp_libdoc.py script (see below).

If you are motivated enough to rebuild the XML files (which is the common psplibdoc format used by various tools), run the `build_xml_from_csv.sh` script (it takes some time to run). Otherwise the XMLs will be updated later.

### Prerequisites
psp_libdoc.py requires python3 with lxml module.

### Most useful psp_libdoc operations
 - Loading source files
    - Load one or more PSP export files
        - psp_libdoc.py -e input_1.exp input_2.exp input_3.exp...

    - Load one or more PSPLibDoc XML files
        - psp_libdoc.py -l input_1.xml input_2.xml input_3.xml...

    - Load one or more NID CSV files (as are present in the PSPLibDoc/ dir in this repo)
        - psp_libdoc.py -i input_1.csv input_2.csv input_3.csv...

 - Update a PSPLibDoc XML file with known NIDs from all loaded sources
    - psp_libdoc.py *sources* -u psp_libdoc_to_update.xml

 - Update a CSV file (as is present in PSPLibDoc/ on this repo) with known NIDs from all loaded sources
    - psp_libdoc.py *sources* -U psp_libdoc_to_update.csv

### Other operations

 - Load one or more PPSSPP source files (HLEFunction arrays)
    - psp_libdoc.py -p input_1.cpp input_2.cpp input_3.cpp...

 - Combination of multiple different sources
    - psp_libdoc.py -l input_1.xml input_2.xml... -e input_1.exp input_2.exp... -p ...

 - Save a combined PSPLibDoc XML file from all loaded sources
    - psp_libdoc.py *sources* -c psp_libdoc.xml
    - scripts/save_combined.sh will create a combined PSPLibDoc file for all firmwares and modules
    - scripts/save_per_fw_version.sh will create a combined PSPLibDoc file for all firmware versions, each containing all modules

 - Save PRX modules as individual PSPLibDoc XML files from all loaded sources
    - psp_libdoc.py *sources* -s outputFolder

 - Export all unknown NIDs from all loaded sources
    - psp_libdoc.py *sources* -o unknown_nids.txt

 - Export all known function names from all loaded sources
    - psp_libdoc.py *sources* -k known_function_names.txt
<br>

### Obfuscated NIDs

In later firmware versions, most NIDs for kernel (and some internal VSH/network) functions were "randomized" (most probably by appending a per-round secret salt string before computing the SHA-1 hash), meaning a single function can have different NIDs across 1.50, 3.70, 3.80, 6.60, etc., and only the original non-obfuscated NID can be confirmed directly by hashing the symbol name. Using binary analysis across decrypted firmwares, we can match newer obfuscated functions and variables back to their former non-obfuscated names.

- `prx_parser.py` parses decrypted PSP PRX binaries directly in pure Python (both pre-3.50 `0x700000A0` and stripped `>=3.50` compressed `0x700000A1` relocations, exports, imports, `.rodata` strings, and vtables) without requiring `prxtool` or `objdump`.
- `detect_obfuscations.py` detects NID obfuscation rounds at the library level (including across PRX renames/splits and binary-verified partial obfuscations on major rounds) and writes `obfuscations.csv`:
  - `./detect_obfuscations.py --fw-dir ../original-psp-fw-decrypted -o obfuscations.csv`
- `match-nids.py` matches obfuscated functions and variables using relocation-normalized code, 1-hop wrapper callees, bottom-up imported NID resolution, cross-module caller witnesses, anchored `.text` address order, Hungarian assignment, and multi-model consensus, writing `obfuscation_pairs.csv`:
  - `./match-nids.py --fw-dir ../original-psp-fw-decrypted -o obfuscation_pairs.csv`
- `build_xml_from_csv.sh` updates `generated-xml/ByModule/` from `PSPLibDoc/` and `obfuscation_pairs.csv`, then rebuilds `generated-xml/PSPLibDoc.xml` and `generated-xml/ByVersion/`.

#### How PSPLibDoc Classifies Obfuscated vs. Non-Obfuscated NIDs

`PSPLibDoc/**/*.csv` is intended to store **non-obfuscated** NIDs (plus rare explicitly annotated VA-alias entries where an obfuscated export points to the exact same function as a known unobfuscated export). Any NID that appears in `generated-xml/ByModule/` but is absent from `PSPLibDoc/**/*.csv` is treated by `build_stats_pages.py` as obfuscated (and resolved to its original name when linked through `obfuscation_pairs.csv`).

We classify a library or NID as obfuscated using four lines of evidence:
1. **Bulk rotation across firmware transitions**: `detect_obfuscations.py` flags a transition when `>20%` of a library's NIDs disappear and `>20%` new NIDs appear in the same firmware update, with `<20%` of the new NIDs matching verified SHA-1 names.
2. **Binary-verified partial rotation**: On major obfuscation rounds, even 1–2 changing NIDs are confirmed as obfuscated when `prx_parser.py` shows identical/near-identical machine code or a shared VA with a bulk-obfuscating sibling library in the same PRX.
3. **Born-obfuscated libraries**: Libraries introduced in FW 2.70+ with 0% SHA-1 name matches that subsequently rotate in bulk on the standard PSP obfuscation rounds (meaning their initial release already used that firmware's obfuscation seed).
4. **Statically obfuscated (salted) libraries**: Libraries whose NIDs never rotate across firmware updates, yet are **proven** not to be raw SHA-1 hashes of their real symbol names—either because a sibling export at the exact same VA in the same PRX has a different, verified unobfuscated NID, or because official Sony SDK symbol names do not hash to the exported NIDs.

Conversely, a NID that **survives unchanged** across a later bulk obfuscation round of its own library is treated as non-obfuscated (Sony excluded certain exports from randomization, typically for compatibility with callers or boot/recovery components).

#### Timeline of Obfuscation Rounds

Major PSP firmware NID rotation rounds occurred at **2.50**, **3.30**, **3.50**, **3.70**, **3.80**, **3.95**, **4.20**, **5.00**, **5.70**, **6.00/6.10**, **6.30**, and **6.60**. Once a library entered the obfuscation schedule, it generally rotated on every subsequent major round unless noted otherwise.

| First Obfuscated | Libraries / Modules | Evidence & Notes |
| --- | --- | --- |
| **2.50** (`2.01→2.50`) | `memlmd` (`memlmd*.prx`), `sceMesgLed_driver` (`mesg_led*.prx`) | First libraries ever obfuscated (executable decryption / security core). Both rotated at `2.01→2.50`, stayed on the 2.50 seed through `3.73`, then rotated at every round from `3.73→3.80` through `6.39→6.60`. |
| **2.70** *(born obfuscated)* | `sceMesgIns_driver` (`mesg_led*.prx`) | Introduced in 2.70 inside `mesg_led.prx` (2 exports, 0 matched). Stayed constant through `3.73` and rotated on the exact same 8 rounds as `sceMesgLed_driver` (`3.80` through `6.60`), proving it was born under the 2.50 seed. |
| **3.30** (`3.11→3.30`) | `sceVshBridge` (`vshbridge.prx`), `sceDve_driver` (`dve.prx` → `display_02g+`), `sceHibari_driver` (`hibari.prx` → `display_02g`); plus **born obfuscated** (pre-export import) `sceUmdCache_driver` (`umdcache*.prx`) | First VSH-to-kernel bridge obfuscation, plus early PSP-2000 driver stubs. `sceVshBridge` rotated at `3.30`, `3.50`, and every round from `3.80` through `6.60` (21 of 189 exports remained unobfuscated at 6.60). Although `dve.prx` and `hibari.prx` were not shipped until `3.60`, `display.prx` (and `vshbridge.prx`) already imported `sceHibari_driver` (`2.70–3.11`, 14 unobfuscated NIDs) and `sceDve_driver` (`2.80–3.11`, 12 unobfuscated NIDs); at `3.11→3.30` all of those imports switched in bulk to the exact obfuscated NIDs later exported in `3.60`, stayed on the `3.30` seed through `3.73`, then rotated at `3.80`, `3.95`, `4.20`/`5.00`, `5.70`/`6.00`, `6.30`, `6.60`. Likewise, `umd9660.prx` already imported `sceUmdCache_driver` in `3.30–3.52` using its exact `3.60` statically-obfuscated NIDs. |
| **3.50** (`3.40→3.50`) | `scePaf` (`paf.prx`), `vsh` (`vshmain.prx`), `sceVshCommonGui`, `sceVshCommonUtil`, `sceVshNetconf`, `sceVshNetconfAoss`, `sceVshNetconfRaku`, `sceHtmlViewerHelper`, `sceUtility_private`, `sceUtility_netparam_internal`, `music_common`, `sceMgVideo_driver`; plus **born obfuscated** `sceNp` (`np.prx`) and `sceNpCore` (`np_core.prx`) | First VSH & utility wave. Most rotated on every round from `3.50` onward (`sceMgVideo_driver` skipped `3.70–4.20` and resumed at `5.00`; `music_common` was removed after `3.52`). `sceNp`/`sceNpCore` debuted in 3.50 with 0 SHA-1 matches and rotated at `3.60→3.70` (and 1 `sceNp` export at `3.93→3.95`), then froze as static obfuscated NIDs for SDK/game compatibility. |
| **3.60** *(first export of 02g drivers)* | `sceUmdCache_driver` (`umdcache*.prx`, static, first imported `3.30`), `sceDve_driver` / `sceHibari_driver` (obfuscated since `3.30` imports above) | PSP-2000 (02g) launch drivers. `sceUmdCache_driver` never rotated, but is **proven statically obfuscated**: its exports `5E50AF3F` and `5EE62B60` share exact VAs (`0x1d90`, `0x1f0c`) with `sceUmdCacheUser`'s verified unobfuscated `03D67340` (`sceUmdCacheGetCacheParam`) and `86B3196A` (`sceUmdCacheGetCacheNum`). By contrast, `sceUsb1Seg`/`_driver` (also born 3.60) was **unobfuscated** in `3.60–4.05` (24/30 matched) and only first obfuscated at `4.20`. |
| **3.70** (`3.60→3.70`) | **33 existing kernel/driver libs**: `sceAta_driver`, `sceAudio_driver`, `sceClockgen_driver`, `sceCodec_driver`, `sceCtrl_driver`, `sceDdr_driver`, `sceDisplay_driver`, `sceDmacplus_driver`, `sceGe_driver`, `sceGpio_driver`, `sceHprm_driver`, `sceI2c_driver`, `sceLcdc_driver`, `sceMSAudio_driver`, `sceMeAudio`, `sceMeAudio_driver`, `sceMeCore_driver`, `sceMeMemory_driver`, `sceMePower_driver`, `sceMeVideo_driver`, `sceMeWrapper_driver`, `sceMgr_driver`, `sceMlnBridge_driver`, `scePower_driver`, `scePwm_driver`, `sceReg_driver`, `sceRtc_driver`, `sceSyscon_driver`, `sceSysreg_driver`, `sceUmd`, `sceUmd9660_driver`, `sceUmdMan_driver`, `sceWlanDrv_driver` (plus `sceNp`/`sceNpCore` above); **born obfuscated VSH/NP libs**: `content_browser`, `file_parser_base`, `music_browser`, `music_parser`, `music_player`, `photo_browser`, `photo_player`, `rss_browser`, `rss_common`, `rss_downloader`, `sceNpAuth`, `sceNpService` | Major kernel driver obfuscation wave. Most rotated on every round from `3.70` through `6.60` (`sceMSAudio_driver` and `sceMgr_driver` paused during `3.80–4.20` and resumed at `5.00`). Note that `sceMlnBridge` (user lib) stayed unobfuscated while `sceMlnBridge_driver` obfuscated. The new 3.70 VSH media libraries debuted with 0 matches and rotated at `3.73→3.80` onward. `sceNpAuth` (static) and `sceNpService` (2 exports rotated at `3.93→3.95`, rest static) follow the salted `sceNp*` convention where known SDK names fail raw SHA-1. |
| **3.80** (`3.73→3.80`) | **Core kernel wave**: `ExceptionManagerForKernel`, `InitForKernel`, `InterruptManagerForKernel`, `IoFileMgrForKernel`, `KDebugForKernel`, `LoadCoreForKernel`, `LoadExecForKernel`, `ModuleMgrForKernel`, `SysMemForKernel`, `SysTimerForKernel`, `sceAudioRouting_driver`, `sceImpose_driver`, `sceLFatFs_driver`, `sceMemab_driver`, `sceSemawm`; **born obfuscated**: `sceUsbstormln_driver` (`usbstormgr.prx`) | Major core kernel obfuscation wave (rotated `3.80` through `6.60`). `sceUsbstormln_driver` debuted in 3.80 already obfuscated (proven via same-VA unobfuscated exports in `sceUsbstormln`, e.g. `30440A8C` = `sceUsbstormlnNotifyResponse`), then bulk-rotated at `5.00` through `6.60`. |
| **3.95** *(born/static)* | `sceHttpStorage_bridge` (`http_storage.prx`), `sceNetUpnp` & `sceNetStun` (`pspnet_upnp.prx`), `sceNpMatching2` (`np_matching2.prx`) | `sceHttpStorage_bridge` (1 export) debuted in 3.95 and rotated from `4.05→4.20` onward. `sceNetUpnp` and `sceNetStun` never rotated, but are **proven statically obfuscated**: official SDK names (`sceNetUpnpInit`, `Term`, `Start`, `Stop`, `GetNatInfo`) do not match raw SHA-1 (`E24220B5` vs `0CF96172`, etc.), matching the same static-salt pattern as `sceNpMatching2` / `sceNpAuth` / `sceNpCommerce2`. |
| **4.20** (`4.05→4.20`) | `sceUsb1Seg`, `sceUsb1Seg_driver`; **born obfuscated**: `sceSamantha_driver` (`display_03g+`), `sceFileParserBase` (renamed from `file_parser_base`) | `sceUsb1Seg`/`_driver` transitioned from unobfuscated (`3.60–4.05`) to obfuscated (`4.20–6.60`). `sceSamantha_driver` (PSP-3000 LCD) debuted obfuscated in 4.20 and rotated from `4.21→5.00` onward. |
| **5.00** *(born obfuscated)* | `sceNpCommerce2` (static), `sceNpCommerce2RegCam`, `sceNpCommerce2Store`, `sceUsbDmb_driver` (and possibly `sceUsbDmb`) | `sceNpCommerce2` uses static salted NIDs like other `sceNp*` user APIs; `RegCam` and `Store` rotated from `5.55→5.70` onward. See special case below for `sceUsbDmb`. |
| **5.50** *(born obfuscated)* | `recommend_browser`, `sceVshRssCommon` (renamed from `rss_common`) | Debuted in 5.50 with 0 matches and rotated from `5.55→5.70` onward. |
| **5.70** (`5.55→5.70`) | **Partial**: `ThreadManForKernel` (1 var), `sceRtc` (1 fun), `sceOpenPSID_driver` (1 fun); **born obfuscated (PSP Go / 05g & new drivers)**: `sceBSMan`, `sceBSMan_driver`, `sceCodepage_driver`, `sceEFlash_driver` (`eflash_05g.prx`), `sceFatfs_driver` (`fatmsef.prx`), `sceHIDSvc_driver`, `sceNp9660_driver`, `scePadSvc_driver`, `sceUsbBSMCDC`, `sceUsbBSMCDC_driver`, `sceUsbPS3Pad`, `sceUsbPS3Pad_driver`, plus **statically obfuscated** `sceUsbHost` / `sceUsbHost_driver` (`usb_host.prx`) | All new 5.70 Bluetooth/Go/codepage/PS3-pad drivers debuted with 0 matches and bulk-rotated at `5.70→6.00` or `5.70→6.10` onward (`sceBSMan` rotated at `5.70→6.10` only, then froze). `sceUsbHost` / `sceUsbHost_driver` never rotated, but is **proven statically obfuscated**: 9 of its 19 exports embed literal `__FUNCTION__` strings inside `usb_host.prx` (`sceUsbHostInit`, `sceUsbHostEnd`, `sceUsbHostGetDeviceInfo`, `sceUsbHostClosePipe`, `sceUsbHostCancelPipe`, `sceUsbHostBulkTransfer`, `sceUsbHostBulkTransferSync`, `sceUsbHostInterruptTransfer`, `sceUsbHostInterruptTransferSync`), and none match the exported NIDs under raw SHA-1 (e.g. `433B2626` vs `D63D346E`, `F29704D3` vs `4F349296`). |
| **6.00** (`5.70→6.00`) | **Partial**: `sceWlanDrv_lib` (2 funcs); **born obfuscated**: `sceNpCamp` (`np_campaign.prx`) | `sceWlanDrv_lib` obfuscated `sceWlanDropCheck` (`F0E897B9`) and `9B74EC2F` (shared with `sceWlanDrv_driver`) from `6.00` onward. `sceNpCamp` debuted in 6.00 with 0 matches and rotated at `6.20→6.30` and `6.39→6.60`. |
| **6.10** *(born obfuscated)* | `sceBtdun_driver`, `sceBtdun_lib` (`btdun.prx`) | Bluetooth DUN libraries; `sceBtdun_lib` was already imported obfuscated in `6.00` by `pspnet_apctl.prx` with the exact same NIDs exported in `6.10` (0 matches), then both rotated at `6.20→6.30` and `6.39→6.60`. |
| **6.30** *(born obfuscated)* | `sceTmdlcd_driver` (`display_07g.prx`), `sceVshNetconf_bt` (`netconf_bt_plugin.prx`) | Debuted in 6.30 with 0 matches and rotated at `6.39→6.60`. |
| **PS Vita ePSP** | `vita-0.945→0.990` (~40 libs), `vita-0.996→1.03` (~43 libs), `vita-2.61→3.00` (`sceMeAudio`), `vita-3.18→3.30` (7 libs: `sceKermit_driver`, `sceKermitPeripheral`, `sceKermitPeripheral_driver`, `sceMeAudio`, `sceMeCore_driver`, `sceUsb_driver`, `sceWlanDrv_lib`) | `detect_obfuscations.py` skips `vita-*` versions because the first two waves mirror PSP base upgrades (`6.20→6.36` and `6.36→6.60`). However, `vita-3.18→3.30` introduced a Vita-specific obfuscation round hitting Kermit, USB, ME, and WLAN drivers (some Kermit NIDs such as `sceKermitInit`/`End` were unobfuscated prior to that round). |

#### Special Cases

- **`memlmd` (`kd/memlmd*.prx`) and `mesg_led.prx`**:
  - `memlmd` was unobfuscated in `1.00–2.01` (`185F0A2A`, `8BDB1A3E`, plus `C3A6F784`, `DF76975E` in 2.00 — all 4 match `sceUtils[Prepare]GetLoadModuleABLength[ByPolling]`). At `2.01→2.50`, all 4 NIDs were obfuscated and a 5th export (`D1732BE4`) was added already obfuscated. Crucially, `memlmd` did **not** re-obfuscate at `3.30`, `3.50`, or `3.70`, yet the 4 exports added in `3.00` (`1570BAB4`, `3E76F7E7`) and `3.70` (`436FC37A`, `D0071311`) were all **born obfuscated** under the 2.50 seed (0 SHA-1 matches, then all 9 rotated together at `3.73→3.80` and every round thereafter).
  - The sibling `semaphore` library inside `memlmd.prx` (`sceUtilsBufferCopy*`) was **never** obfuscated.
  - `mesg_led.prx` mirrors this exact split: `sceMesgLed_driver` obfuscated at `2.01→2.50` (with 2.70/3.00/3.70 additions and sibling `sceMesgIns_driver` born obfuscated under the 2.50 seed, all rotating from `3.80` onward), while sibling libraries `sceMesgd_driver`, `sceNwman_driver`, `sceResmgr`, and `sceResmgr_driver` (present since `1.00`) never obfuscated.
- **Partial obfuscations (1–2 exports only)**:
  - `ThreadManForKernel` only obfuscated a single variable (`3CFBDD51`) from `5.70` onward; the other 149 exports stayed unobfuscated.
  - `sceRtc` only obfuscated a single function (`A93CF7D8`, shared with `sceRtc_driver`) from `5.70` onward; the other 46 user exports stayed unobfuscated.
  - `sceOpenPSID_driver` only obfuscated 1 of 4 exports (`FD7BFE3B`) from `5.70` onward.
  - `sceWlanDrv_lib` only obfuscated 2 of 23 exports (`F0E897B9` `sceWlanDropCheck` and `9B74EC2F`) from `6.00` onward.
- **Unobfuscated survivors inside bulk-obfuscated libraries**:
  - Many bulk-obfuscated kernel libraries kept a subset of exports unobfuscated through `6.61` (for example, `IoFileMgrForKernel` 39/52, `sceSyscon_driver` 34/150, `sceSysreg_driver` 22/178, `sceVshBridge` 21/189, `sceUmdMan_driver` 14/79, `sceAta_driver` 13/57, `InterruptManagerForKernel` 12/51, `InitForKernel` 9/16, `scePower_driver` 8/88, `sceDisplay_driver` 6/46, `sceCodec_driver`/`sceHprm_driver`/`sceClockgen_driver`/`sceGpio_driver`/`sceUmd` 5 each, `KDebugForKernel` 3/29, `sceLFatFs_driver` 3/6, `ExceptionManagerForKernel` 2/11, `sceDdr_driver` 1/14, `sceWlanDrv_driver` 1/32).
  - Notably, `sceEFlash_driver` (`eflash_05g.prx`, born obfuscated in `5.70`) has **2 surviving non-obfuscated NIDs** (`63F1149A` `sceEFlashDeviceUpdateFirmware`, `9317C91A` `sceEFlashDeviceGetDeviceInfo`) that remained constant across `5.70→6.10→6.30→6.60` while its other 7 exports rotated on every round—both are now SHA-1 matched, confirming they were never obfuscated. Similarly, `sceOpenPSID_driver`'s survivor `8546569E` is now matched (`sceOpenPSIDGetM1`), while unmatched survivors still exist in `scePower_driver` (`469989AD`), `sceSyscon_driver` (`0B51E34D`, etc.), and `sceLFatFs_driver` (`F1FBA85F`).
- **`sceUsbDmb` vs. `sceUsbDmb_driver` (`kd/usbdmb*.prx`)**:
  - Introduced in `5.00` with 27 exports sharing **identical** NIDs between `sceUsbDmb` and `sceUsbDmb_driver` in `5.00–5.55`. From `5.55→5.70` onward, `sceUsbDmb_driver` rotated on every round (`5.70`, `6.00`, `6.30`, `6.60`) while user-mode `sceUsbDmb` remained frozen at the `5.00` NIDs. Because 0/27 of the `5.00` NIDs match standard guesses, `sceUsbDmb` is currently stripped on the hypothesis that both libraries were born statically salted in `5.00` (like `sceNp*`), though it remains unconfirmed whether the `5.00` NIDs were originally unobfuscated.
- **Pre-module / import-only unobfuscated NIDs**:
  - Scanning module imports across all firmwares (`1.00–6.61`) reveals three libraries whose unobfuscated NIDs were imported in earlier firmwares despite never being exported unobfuscated in any retail firmware PRX:
    - `sceDve_driver` (`kd/dve.csv`): 12 unobfuscated NIDs imported in `2.80–3.11` (`display.prx`: 8, `vshbridge.prx` `3.10–3.11`: 4) before switching to its `3.60` obfuscated NIDs at `3.11→3.30`.
    - `sceHibari_driver` (`kd/hibari.csv`): 14 unobfuscated NIDs imported in `2.70–3.11` (`display.prx`) before switching to its `3.60` obfuscated NIDs at `3.11→3.30`.
    - `sceBase64` (`kd/libbase64.csv`): 2 unobfuscated NIDs (`sceBase64Decoder`, `sceBase64Encoder`) imported by `libhttp.prx` in `1.00–1.52`, never exported by any firmware PRX.
  - Conversely, `sceUmdCache_driver` (imported `3.30–3.52` by `umd9660.prx`, first exported `3.60`) and `sceBtdun_lib` (imported `6.00` by `pspnet_apctl.prx`, first exported `6.10`) already used their born-obfuscated NIDs from their very first import.
- **`mcore` (`vsh/module/mcore.prx`)**:
  - `detect_obfuscations.py` explicitly excludes `mcore` at `3.40→4.00` and `5.05→5.50`: those transitions reflect large C++/library API rewrites rather than NID obfuscation.

#### Libraries Treated as Non-Obfuscated Without Hard Proof Yet

Several libraries introduced in `2.70+` (or Vita-only) have **0% SHA-1 matched names** and **never rotated** across firmware updates. Because there is no rotation, no conflicting VA-alias, and no contradictory SDK symbol name, PSPLibDoc conservatively keeps them in `PSPLibDoc/**/*.csv` as non-obfuscated until proven otherwise:

- **High suspicion of static obfuscation (post-3.50 kernel/security/bridge drivers)**:
  - `sceInput_driver` (`kd/input_05g.prx`, 31 funcs, `5.70–6.61`): PSP Go slide/input driver; debuted alongside the born-obfuscated `5.70` Go drivers (`eflash_05g`, `padsvc`, `hidsvc`, `bsman`), yet never rotated at `6.00`, `6.30`, or `6.60`.
  - `sceNetApctl_lib2` (`kd/pspnet_apctl*.prx`, 6 funcs, `3.70–6.61`): never rotated; could be unobfuscated internal Apctl helpers or statically salted like `sceNetUpnp`.
  - `sceDdrdb` (`kd/openpsid.prx`, 1 func, `5.00–vita`), `sceMgMemoryStick_driver` (`kd/mgr.prx`, 1 func, `3.70–6.61`), `scePspNpDrmVideoKey_driver` (`kd/npdrm.prx`, 1 func, `3.50–5.05`), `sceUsbSer` (`kd/usb.prx`, 1 func, `5.70–6.61`).
  - *(Previously listed here as suspicious, `scePauth`/`scePauth_driver` [`scePauthDataXDecrypt`, `scePauthDataXXDecrypt`] and `sceMlnBridge_msapp_driver` [`_mlnMlnBridgeMSAppStart`, `_mlnMlnBridgeMSAppStop`] have since been 100% SHA-1 matched, confirming they were never obfuscated.)*
- **Likely genuinely non-obfuscated (just uncracked naming conventions)**:
  - `sceVe` (`vsh/module/skype_ve*.prx`, 30 funcs, `3.90–6.61`) and `sceSkypeIo` (`vsh/module/skype_main_plugin.prx`, 21 funcs, `5.70–6.61`): third-party Skype/GIPS VoiceEngine exports and PSP Go `ef0:`/`ms0:` `IoFileMgrForUser` wrappers, never rotated (though `sceSkypeIo` may also be statically salted since none of the 18 direct `sceIo*` wrapper names match standard prefixes).
  - `marlindownloader` (`5.50–6.61`, 9 funcs), `mlnapp_proxy` / `mlnapp_proxy_hwd` (`6.20–6.61`, 11 + 1 funcs), `mlnusb` (`4.00–6.61`, 2 funcs): Marlin DRM VSH/user helpers, never rotated.
  - Small VSH/user exports: `sceHVFlash_Module` (`2.70`, 1 func), `sceMsVideo` (`2.80`, 1 func), `sceVideo` (`2.80`, 1 func), `sceOnesegLnch` (`3.70`, 4 funcs), `sceGe_lazy` (`3.80`, 1 func), `sceMsVideoPluginHeap` (`3.80`, 4 funcs).
  - Vita-only libraries without decrypted PRXs for verification: `sceKermitMemory_driver` (3), `sceKermitMsfs_driver` (6), `sceKermitTTY_driver` (1), `sceFlashMapper_driver` (1). (`sceKermitPeripheral` pre-3.30 is now confirmed non-obfuscated with 2/4 SHA-1 matches.)
- *(By contrast, `0%`-matched libraries introduced before 2.50—such as `sceMesgd_driver` and `sceSemawm` from `1.00`, and `sceMcctrl` from `2.00`—predate general NID obfuscation and never rotated [until `sceSemawm` obfuscated at `3.80`], so they are certainly non-obfuscated and simply uncracked; earlier `0%`-matched `1.00` peers `sceNwman_driver`, `sceMe4VSH_driver`, and `sceResmgr`/`sceResmgr_driver` now all have SHA-1 matches.)*

<br>

### Misc tools
 - Check if NIDs are marked "matching" if and only if they actually match
   - ./verify-sources.py

 - Generate a page containing the statistics of known and unknown NIDs
   - ./build_stats_pages.py
<br>

## Firmware Notes
 - Firmware 1.00 is an accidentally leaked pre-release firmware by Sony (also known as 1.00 Bogus)
 - Firmware 1.03 is the actual PSP Japan release firmware (VSH only reports 1.00)
 - Firmwares in the ePSPVitaLibDoc folder refer to PS Vita firmware
 - The PS Vita ePSP emulator was based on different PSP firmwares throughout its lifecycle
    - Since PS Vita ePSP 0.931 -> PSP 6.20
    - Since PS Vita ePSP 0.990 -> PSP 6.36
    - Since PS Vita ePSP 1.03 -> PSP 6.60
    - Since PS Vita ePSP 3.36 -> PSP 6.61
<br>

## Credits
A big thanks goes to
 - All original PSPLibDoc contributers
 - All PPSSPP contributers for additional user library symbols
 - All uOFW contributors for updated 6.60 and 6.61 symbols
 - artart78, Draan, efonte, GrapheneCt, sajattack, SilverSpring, zecoxao, Spenon-Dev, GrayJack for additional symbol sources and NIDs
 - Spenon-Dev for the original repo [here](https://github.com/Spenon-dev/PSPLibDoc)
