#! /bin/bash
set -e

PRX_FOLDERS=("kd" "vsh/module")

# Collect all CSV and ByModule XML files so obfuscated libraries that moved or
# split across PRXs (e.g. init.prx -> modulemgr.prx, codec.prx -> codec_0xg.prx)
# can resolve their unobfuscated roots via obfuscation_pairs.csv.

CSV_FILES=()
XML_FILES=()
for PRX_FOLDER in "${PRX_FOLDERS[@]}"; do
    CSV_PATH="./PSPLibDoc/${PRX_FOLDER}"
    XML_PATH="./generated-xml/ByModule/${PRX_FOLDER}"
    if [ -d "${CSV_PATH}" ]; then
        for CSV_FILE in "${CSV_PATH}"/*.csv; do
            CSV_FILES+=("$CSV_FILE")
        done
    fi
    if [ -d "${XML_PATH}" ]; then
        for XML_FILE in "${XML_PATH}"/*.xml; do
            XML_FILES+=("$XML_FILE")
        done
    fi
done

./psp_libdoc.py -i "${CSV_FILES[@]}" -O ./obfuscation_pairs.csv -u "${XML_FILES[@]}"

# Regenerate the combined and per-firmware XMLs from scratch

./scripts/save_combined.sh
./scripts/save_per_fw_version.sh
