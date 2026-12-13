#!/usr/bin/env bash
set -euo pipefail

####################
## EDIT THIS VAR  ##

TARGET_DIR="/data/storage0/Games/FalloutNV_TTW"


### DO NOT EDIT LINES BELOW ###

SCRIPT="$(readlink -f "${BASH_SOURCE[0]}")"
DIR="$(dirname "$SCRIPT")"

TARGET="i686-pc-windows-gnu"
BUILD_TYPE="${BUILD_TYPE:-release}"

LOADER_DLL="dinput8.dll"
CORE_DLL="psycho_engine_fixes.dll"
HELPER_DLL="psycho_engine_fixes_helper.dll"
OMV_DLL="omv.dll"
ATOM_DLL="atom.dll"
ENGINE_CFGNAME="psycho_engine_fixes.toml"
OMV_CFGNAME="omv.toml"
OMV_DEFAULT_CFGNAME="omv.default.toml"
OMV_NOTICENAME="THIRD_PARTY_NOTICES.md"
ATOM_MCM_NAME="Atom.json"

BIN_DIR="$DIR/target/$TARGET/$BUILD_TYPE"
LOADER_BIN="$BIN_DIR/$LOADER_DLL"
CORE_BIN="$BIN_DIR/$CORE_DLL"
HELPER_BIN="$BIN_DIR/$HELPER_DLL"
OMV_BIN="$BIN_DIR/$OMV_DLL"
ATOM_BIN="$BIN_DIR/$ATOM_DLL"
ENGINE_CFG="$DIR/psycho-engine-fixes/config/$ENGINE_CFGNAME"
OMV_CFG="$DIR/omv/config/$OMV_CFGNAME"
OMV_NOTICE="$DIR/omv/$OMV_NOTICENAME"
ATOM_MCM_SRC="$DIR/atom/mcm/$ATOM_MCM_NAME"
ATOM_LOOT_RULES_SRC="$DIR/atom/config/LootRules"
PSYCHO_SCRIPTS_SRC="$DIR/psycho-scripts/Data/NVSE/plugins/scripts"
OMV_SHADER_SRC_DIR="$DIR/omv/shaders/runtime"
OMV_LUT_SRC_DIR="$DIR/omv/luts"
STALE_OMV_SHADER_FILES=(
    "00_fast_ao.hlsl"
    "00_fast_ao.toml"
    "02_contact_ao.hlsl"
    "02_contact_ao.toml"
    "03_first_person_wall_clip.hlsl"
    "03_first_person_wall_clip.toml"
    "07_blooming_hdr_lite.hlsl"
    "07_blooming_hdr_lite.toml"
    "09_sunshafts_lite.hlsl"
    "09_sunshafts_lite.toml"
    "03_fast_fxaa.hlsl"
    "03_fast_fxaa.toml"
)

GAME_ROOT="$TARGET_DIR/FalloutNV"
GAME_SYRINGE_DIR="$GAME_ROOT/syringe"
LEGACY_GAME_MODS_DIR="$GAME_ROOT/mods"
MO2_MODS_DIR="$TARGET_DIR/mods"

# Keep the xNVSE plugin path compatible with the old psycho-nvse installer.
NVSE_PLUGIN_DIR="$TARGET_DIR/mods/psycho_nvse/nvse/plugins"
OMV_MOD_DIR="$MO2_MODS_DIR/omv"
OMV_PLUGIN_DIR="$OMV_MOD_DIR/NVSE/plugins"
OMV_DATA_DIR="$OMV_PLUGIN_DIR/omv"
OMV_SHADER_DIR="$OMV_DATA_DIR/shaders"
OMV_LUT_DIR="$OMV_DATA_DIR/luts"
OMV_LEGACY_PLUGIN_DIR="$OMV_MOD_DIR/nvse/plugins"
OMV_LEGACY_DATA_DIR="$OMV_MOD_DIR/omv"
OMV_LEGACY_SHADER_DIR="$OMV_LEGACY_DATA_DIR/shaders"
ATOM_MOD_DIR="$MO2_MODS_DIR/Atom"
ATOM_PLUGIN_DIR="$ATOM_MOD_DIR/NVSE/plugins"
ATOM_MCM_DIR="$ATOM_MOD_DIR/MCM"
ATOM_LOOT_RULES_DIR="$ATOM_MOD_DIR/config/Atom/LootRules"
PSYCHO_SCRIPTS_DIR="$MO2_MODS_DIR/psycho-scripts/NVSE/plugins/scripts"

LOADER_PATH="$GAME_ROOT/$LOADER_DLL"
CORE_PATH="$GAME_SYRINGE_DIR/$CORE_DLL"
HELPER_PATH="$NVSE_PLUGIN_DIR/$HELPER_DLL"
OMV_PATH="$OMV_PLUGIN_DIR/$OMV_DLL"
ENGINE_CFG_PATH="$GAME_SYRINGE_DIR/$ENGINE_CFGNAME"
OMV_CFG_PATH="$OMV_DATA_DIR/$OMV_CFGNAME"
OMV_DEFAULT_CFG_PATH="$OMV_DATA_DIR/$OMV_DEFAULT_CFGNAME"
OMV_NOTICE_PATH="$OMV_DATA_DIR/$OMV_NOTICENAME"
ATOM_PATH="$ATOM_PLUGIN_DIR/$ATOM_DLL"
ATOM_MCM_PATH="$ATOM_MCM_DIR/$ATOM_MCM_NAME"

function build_rust() {
    local profile_args=()
    if [[ "$BUILD_TYPE" = "release" ]]; then
        profile_args+=(--release)
    fi

    cargo build \
        --target "$TARGET" \
        "${profile_args[@]}" \
        "$@"
}

function require_files() {
    local path
    for path in "$@"; do
        if [[ ! -f "$path" ]]; then
            echo "Missing install input: $path" >&2
            return 1
        fi
    done
}

function remove_if_exists() {
    local path="$1"
    if [[ -f "$path" ]]; then
        rm -f "$path" || return
        echo "Removed stale file: $path"
    fi
}

function install_engine_fixes() {
    require_files "$LOADER_BIN" "$CORE_BIN" "$ENGINE_CFG" || return
    mkdir -p "$GAME_SYRINGE_DIR" || return
    cp "$LOADER_BIN" "$LOADER_PATH" || return
    cp "$CORE_BIN" "$CORE_PATH" || return
    cp "$ENGINE_CFG" "$ENGINE_CFG_PATH" || return

    # The per-cell TOML override was removed; clean up any deployed copy.
    remove_if_exists "$GAME_SYRINGE_DIR/psycho_occlusion_planes.toml" || return
    remove_if_exists "$LEGACY_GAME_MODS_DIR/psycho.toml" || return
    remove_if_exists "$LEGACY_GAME_MODS_DIR/psycho.dll" || return
    remove_if_exists "$LEGACY_GAME_MODS_DIR/$ENGINE_CFGNAME" || return
    remove_if_exists "$LEGACY_GAME_MODS_DIR/$CORE_DLL"
}

function install_helper() {
    require_files "$HELPER_BIN" || return
    mkdir -p "$NVSE_PLUGIN_DIR" || return
    cp "$HELPER_BIN" "$HELPER_PATH" || return

    remove_if_exists "$NVSE_PLUGIN_DIR/psycho-nvse.toml" || return
    remove_if_exists "$NVSE_PLUGIN_DIR/psycho.toml" || return
    remove_if_exists "$NVSE_PLUGIN_DIR/psycho_nvse.dll" || return
    remove_if_exists "$GAME_ROOT/Data/NVSE/Plugins/psycho-nvse.toml" || return
    remove_if_exists "$GAME_ROOT/Data/NVSE/Plugins/psycho.toml" || return
    remove_if_exists "$GAME_ROOT/Data/NVSE/Plugins/psycho_nvse_helper.dll" || return
    remove_if_exists "$GAME_ROOT/Data/NVSE/Plugins/psycho_engine_fixes_helper.dll"
}

function install_omv() {
    require_files "$OMV_BIN" "$OMV_CFG" "$OMV_NOTICE" || return
    mkdir -p "$OMV_SHADER_DIR" "$OMV_LUT_DIR" || return
    cp "$OMV_BIN" "$OMV_PATH" || return
    cp "$OMV_CFG" "$OMV_DEFAULT_CFG_PATH" || return
    if [[ ! -f "$OMV_CFG_PATH" ]]; then
        cp "$OMV_CFG" "$OMV_CFG_PATH" || return
    fi
    cp "$OMV_NOTICE" "$OMV_NOTICE_PATH" || return

    local stale_shader
    for stale_shader in "${STALE_OMV_SHADER_FILES[@]}"; do
        remove_if_exists "$OMV_SHADER_DIR/$stale_shader" || return
    done

    if [[ -d "$OMV_SHADER_SRC_DIR" ]]; then
        find "$OMV_SHADER_SRC_DIR" \
            -maxdepth 1 \
            -type f \
            \( -iname '*.hlsl' -o -iname '*.pso' -o -iname '*.cso' -o -iname '*.toml' \) \
            -exec cp -t "$OMV_SHADER_DIR/" '{}' + || return
    fi

    if [[ -d "$OMV_LUT_SRC_DIR" ]]; then
        find "$OMV_LUT_SRC_DIR" \
            -maxdepth 1 \
            -type f \
            -iname '*.cube' \
            -exec cp -t "$OMV_LUT_DIR/" '{}' + || return
    fi

    remove_if_exists "$OMV_LEGACY_PLUGIN_DIR/$OMV_DLL" || return
    remove_if_exists "$OMV_LEGACY_DATA_DIR/$OMV_CFGNAME" || return

    for stale_shader in "${STALE_OMV_SHADER_FILES[@]}"; do
        remove_if_exists "$OMV_LEGACY_SHADER_DIR/$stale_shader" || return
    done

    if [[ -d "$OMV_SHADER_SRC_DIR" && -d "$OMV_LEGACY_SHADER_DIR" ]]; then
        local shader_path
        while IFS= read -r -d '' shader_path; do
            remove_if_exists "$OMV_LEGACY_SHADER_DIR/${shader_path##*/}" || return
        done < <(
            find "$OMV_SHADER_SRC_DIR" \
                -maxdepth 1 \
                -type f \
                \( -iname '*.hlsl' -o -iname '*.pso' -o -iname '*.cso' -o -iname '*.toml' \) \
                -print0
        )
    fi
}

function install_atom() {
    require_files "$ATOM_BIN" "$ATOM_MCM_SRC" "$ATOM_LOOT_RULES_SRC"/*.toml || return
    mkdir -p "$ATOM_PLUGIN_DIR" "$ATOM_MCM_DIR" "$ATOM_LOOT_RULES_DIR" || return
    cp "$ATOM_BIN" "$ATOM_PATH" || return
    cp "$ATOM_MCM_SRC" "$ATOM_MCM_PATH" || return
    cp "$ATOM_LOOT_RULES_SRC"/*.toml "$ATOM_LOOT_RULES_DIR/"
}

function install_psycho_scripts() {
    local scripts=("$PSYCHO_SCRIPTS_SRC"/*.txt)
    if [[ ! -f "${scripts[0]:-}" ]]; then
        return 0
    fi
    require_files "${scripts[@]}" || return
    mkdir -p "$PSYCHO_SCRIPTS_DIR" || return
    cp "${scripts[@]}" "$PSYCHO_SCRIPTS_DIR/" || return
    echo "Psycho Scripts installed."
}

function build_and_install() {
    local name="$1"
    local installer="$2"
    shift 2

    echo "Building $name..."
    if ! build_rust "$@"; then
        echo "$name build failed; installation skipped." >&2
        return 1
    fi
    # Bash disables errexit in this condition, so installers check each step.
    if ! "$installer"; then
        echo "$name installation failed." >&2
        return 1
    fi
    echo "$name installed."
}

cd "$DIR"
echo "Build type: $BUILD_TYPE"
echo "Target:     $TARGET"

status=0
# Engine Fixes ships with the Syringe loader. Each other mod ships on its own.
build_and_install "Engine Fixes" install_engine_fixes -p syringe -p psycho-engine-fixes || status=1
build_and_install "Engine Fixes Helper" install_helper -p psycho-engine-fixes-helper || status=1
build_and_install "OMV" install_omv -p omv || status=1
build_and_install "Atom" install_atom -p atom || status=1
install_psycho_scripts || status=1
exit "$status"
