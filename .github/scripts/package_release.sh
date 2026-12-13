#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <version-tag>" >&2
    exit 2
fi

VERSION="$1"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
RELEASE_DIR="$WORKSPACE_DIR/.release"
TARGET="i686-pc-windows-gnu"

LOADER_DLL="dinput8.dll"
CORE_DLL="psycho_engine_fixes.dll"
HELPER_DLL="psycho_engine_fixes_helper.dll"
OMV_DLL="omv.dll"
ATOM_DLL="atom.dll"
CONFIG_FILE="psycho_engine_fixes.toml"
OMV_CONFIG_SOURCE_FILE="omv.toml"
OMV_DEFAULT_CONFIG_FILE="omv.default.toml"
ATOM_MCM_FILE="Atom.json"

LOADER_PATH="$WORKSPACE_DIR/target/$TARGET/release/$LOADER_DLL"
CORE_PATH="$WORKSPACE_DIR/target/$TARGET/release/$CORE_DLL"
HELPER_PATH="$WORKSPACE_DIR/target/$TARGET/release/$HELPER_DLL"
OMV_PATH="$WORKSPACE_DIR/target/$TARGET/release/$OMV_DLL"
ATOM_PATH="$WORKSPACE_DIR/target/$TARGET/release/$ATOM_DLL"
CONFIG_PATH="$WORKSPACE_DIR/psycho-engine-fixes/config/$CONFIG_FILE"
OMV_CONFIG_PATH="$WORKSPACE_DIR/omv/config/$OMV_CONFIG_SOURCE_FILE"
OMV_SHADER_SOURCE_DIR="$WORKSPACE_DIR/omv/shaders/runtime"
OMV_LUT_SOURCE_DIR="$WORKSPACE_DIR/omv/luts"
ATOM_MCM_PATH="$WORKSPACE_DIR/atom/mcm/$ATOM_MCM_FILE"
ATOM_LOOT_RULES_DIR="$WORKSPACE_DIR/atom/config/LootRules"
PSYCHO_SCRIPTS_DIR="$WORKSPACE_DIR/psycho-scripts/Data/NVSE/plugins/scripts"

CORE_ARCHIVE="psycho-engine-fixes-$VERSION.zip"
HELPER_ARCHIVE="psycho-engine-fixes-nvse-helper-$VERSION.zip"
OMV_ARCHIVE="omv-nvse-$VERSION.zip"
ATOM_ARCHIVE="atom-nvse-$VERSION.zip"
SCRIPTS_ARCHIVE="psycho-scripts-$VERSION.zip"
archives=("$CORE_ARCHIVE" "$HELPER_ARCHIVE" "$OMV_ARCHIVE" "$ATOM_ARCHIVE")

echo "Building GitHub release artifacts ($TARGET, $VERSION)..."
cargo build --release --target "$TARGET" -p syringe -p psycho-engine-fixes -p psycho-engine-fixes-helper -p omv -p atom

for path in "$LOADER_PATH" "$CORE_PATH" "$HELPER_PATH" "$OMV_PATH" "$ATOM_PATH" "$CONFIG_PATH" "$OMV_CONFIG_PATH" "$ATOM_MCM_PATH" "$ATOM_LOOT_RULES_DIR"/*.toml; do
    if [[ ! -f "$path" ]]; then
        echo "ERROR: missing release input: $path" >&2
        exit 1
    fi
done
if [[ ! -d "$OMV_SHADER_SOURCE_DIR" ]]; then
    echo "ERROR: missing release input directory: $OMV_SHADER_SOURCE_DIR" >&2
    exit 1
fi
if [[ ! -d "$OMV_LUT_SOURCE_DIR" ]]; then
    echo "ERROR: missing release input directory: $OMV_LUT_SOURCE_DIR" >&2
    exit 1
fi

bash "$SCRIPT_DIR/verify_syringe_pe.sh" "$LOADER_PATH"

mkdir -p "$RELEASE_DIR"
rm -f \
    "$RELEASE_DIR/$CORE_ARCHIVE" \
    "$RELEASE_DIR/$HELPER_ARCHIVE" \
    "$RELEASE_DIR/$OMV_ARCHIVE" \
    "$RELEASE_DIR/$ATOM_ARCHIVE" \
    "$RELEASE_DIR/$SCRIPTS_ARCHIVE"

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT

pack_dir() {
    local source_dir="$1"
    local archive_name="$2"

    (cd "$source_dir" && zip -qr "$RELEASE_DIR/$archive_name" .)
}

# Core game-root layout: early loader, engine-fixes DLL, and configuration.
mkdir -p "$STAGING/core/syringe"
cp "$LOADER_PATH" "$STAGING/core/$LOADER_DLL"
cp "$CORE_PATH" "$STAGING/core/syringe/$CORE_DLL"
cp "$CONFIG_PATH" "$STAGING/core/syringe/$CONFIG_FILE"
pack_dir "$STAGING/core" "$CORE_ARCHIVE"

# Optional xNVSE helper, packaged as a conventional Data-directory mod.
mkdir -p "$STAGING/helper/Data/NVSE/plugins"
cp "$HELPER_PATH" "$STAGING/helper/Data/NVSE/plugins/$HELPER_DLL"
pack_dir "$STAGING/helper" "$HELPER_ARCHIVE"

# OMV xNVSE plugin, configuration, and loose runtime shaders.
mkdir -p "$STAGING/omv/Data/NVSE/plugins/omv/shaders"
mkdir -p "$STAGING/omv/Data/NVSE/plugins/omv/luts"
cp "$OMV_PATH" "$STAGING/omv/Data/NVSE/plugins/$OMV_DLL"
cp "$OMV_CONFIG_PATH" "$STAGING/omv/Data/NVSE/plugins/omv/$OMV_DEFAULT_CONFIG_FILE"
find "$OMV_SHADER_SOURCE_DIR" \
    -maxdepth 1 \
    -type f \
    \( -iname '*.hlsl' -o -iname '*.toml' \) \
    -exec cp '{}' "$STAGING/omv/Data/NVSE/plugins/omv/shaders/" \;
find "$OMV_LUT_SOURCE_DIR" \
    -maxdepth 1 \
    -type f \
    -iname '*.cube' \
    -exec cp '{}' "$STAGING/omv/Data/NVSE/plugins/omv/luts/" \;
pack_dir "$STAGING/omv" "$OMV_ARCHIVE"

# Atom is an ESP-less xNVSE plugin with a JSON-owned MCM Extender menu.
mkdir -p "$STAGING/atom/Data/NVSE/plugins"
mkdir -p "$STAGING/atom/Data/MCM"
mkdir -p "$STAGING/atom/Data/config/Atom/LootRules"
cp "$ATOM_PATH" "$STAGING/atom/Data/NVSE/plugins/$ATOM_DLL"
cp "$ATOM_MCM_PATH" "$STAGING/atom/Data/MCM/$ATOM_MCM_FILE"
cp "$ATOM_LOOT_RULES_DIR"/*.toml "$STAGING/atom/Data/config/Atom/LootRules/"
pack_dir "$STAGING/atom" "$ATOM_ARCHIVE"

scripts=("$PSYCHO_SCRIPTS_DIR"/*.txt)
if [[ -f "${scripts[0]:-}" ]]; then
    mkdir -p "$STAGING/psycho-scripts/Data/NVSE/plugins/scripts"
    cp "${scripts[@]}" "$STAGING/psycho-scripts/Data/NVSE/plugins/scripts/"
    pack_dir "$STAGING/psycho-scripts" "$SCRIPTS_ARCHIVE"
    archives+=("$SCRIPTS_ARCHIVE")
fi

if zipinfo -1 "$RELEASE_DIR/$OMV_ARCHIVE" \
    | grep -Eiq '(^|/)(cache/|.*\.(cso|pso)$)'; then
    echo "ERROR: OMV release contains generated shader bytecode or a cache directory" >&2
    exit 1
fi

echo "Release archives:"
for archive in "${archives[@]}"; do
    size="$(du -h "$RELEASE_DIR/$archive" | cut -f1)"
    echo "  $RELEASE_DIR/$archive ($size)"
done
