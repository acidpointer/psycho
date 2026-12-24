"""Decode saved perf stacks into an offline CPU timeline and a reusable JSON report.

Only the sampled instruction contributes self cost. Caller addresses point
after the call. Keep the raw addresses alongside the grouped display frames.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from statistics import median
import tempfile

import psycho_env

FNV = "42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c"
# Half-open function ranges from fnv_decomp/build/units.json for 1.4.0.525.
# Keep these useful even on machines without the optional research checkout.
# See fnv_location_performance_static_audit.md and the retained x86 traces.
ENGINE = {
    0x455490: (0x4555FF, "Scripts", "Run cell and quest scripts", "TES_RunScripts"),
    0x49DA80: (0x49DAF2, "Scene", "Check a point against the camera", "NiCamera::ClassifyPoint"),
    0x4B4880: (0x4B4904, "Scene", "Invert object transform", "NiTransform::CalculateInverse"),
    0x4EFF50: (0x4EFFFF, "Scene", "Update animation controllers", "UpdateTimeControllers"),
    0x54C740: (0x54C8B2, "Scripts", "Run local cell scripts", "TESObjectCELL::RunScripts"),
    0x565870: (0x5659E9, "Scripts", "Run an object script", "TESObjectREFR::RunScript"),
    0x593DB0: (0x594B54, "Scripts", "Evaluate an expression", "CExpression::Eval"),
    0x5A8EF0: (0x5A8F35, "Scripts", "Check an action flag", "CheckActionFlag"),
    0x5A90B0: (0x5A9137, "Scripts", "Find a recorded action", "GetActionObject"),
    0x5AC1E0: (0x5AC331, "Scripts", "Execute a script", "Script::Run"),
    0x5CA1C0: (0x5CA1F6, "Scripts", "Test an event flag", "CheckFlagFunction"),
    0x5CA6E0: (0x5CA7F4, "Scripts", "Check what hit an object", "OnHitWith"),
    0x5E0D20: (0x5E113D, "Scripts", "Execute script instructions", "Runner::RunScript"),
    0x5E1550: (0x5E23E4, "Scripts", "Evaluate a script line", "ScriptRunner::EvaluateLine"),
    0x5E2590: (0x5E2730, "Scripts", "Dispatch a script", "ScriptRunManager::Run"),
    0x60D4D0: (0x60D509, "Scripts", "Run a quest script", "TESQuest::RunScript"),
    0x6A6FA0: (0x6A78C8, "Simulation", "Find navigation connections", "FindEdgeConnections"),
    0x86A850: (0x86BA04, "Engine", "Game entry", "WinMain"),
    0x86E650: (0x86EF30, "Engine", "Advance the game loop", "Main_OnIdle"),
    0x86F670: (0x86F6A0, "Scripts", "Update game scripts", "Main_RunScripts"),
    0x86F940: (0x86FB93, "Simulation", "Update the player", "Main_OnIdle_UpdatePlayer"),
    0x86FF70: (0x8705C0, "Engine", "Complete frame", "Main_Swap"),
    0x8705D0: (0x870607, "Engine", "Post-frame processing", "TESMain_PostSwapProcess"),
    0x8706B0: (0x870769, "Rendering", "Draw the world", "Main_DrawWorld"),
    0x870BD0: (0x871214, "Rendering", "Draw the main scene", "DrawWorldStandard"),
    0x93E860: (0x944262, "Simulation", "Update player state", "PlayerCharacter_Update"),
    0xA5DD70: (0xA5DECE, "Scene", "Update child objects", "NiNode::UpdateDownwardPass"),
    0xA7F3F0: (0xA7F553, "Scene", "Merge object bounds", "NiBound::Merge"),
    0xA7FDD0: (0xA7FE96, "Scene", "Update object bounds", "NiBound::Update"),
    0xA80710: (0xA80813, "Scene", "Update mesh bounds", "NiGeometry::UpdateWorldBound"),
    0xA86530: (0xA86657, "Scene", "Update detail level bounds", "NiScreenLODData::UpdateScreenBound"),
    0xB4E490: (0xB4EA16, "Scene", "Check visible fading objects", "BSFadeNode::OnVisible"),
    0xB64020: (0xB64434, "Rendering", "Process render commands", "ProcessCommands"),
    0xB67BE0: (0xB683DE, "Rendering", "Build shader passes", "Shader::GetPasses"),
    0xB70820: (0xB70DDC, "Rendering", "Update water tint", "UpdateWaterTint"),
    0xB78A90: (0xB78EE7, "Rendering", "Update lighting pass", "UpdateLightPass"),
    0xB7C7B0: (0xB7C843, "Rendering", "Prepare directional light", "ShadowLightShader_SetupGeometryOpt_LightDir"),
    0xB7DDE0: (0xB7DEA3, "Rendering", "Set up lighting shader", "ShadowLightShader_Setup_ADT_Opt"),
    0xB994F0: (0xB9962B, "Rendering", "Submit a render pass", "RenderPassImmediately"),
    0xB99A90: (0xB99AFA, "Rendering", "Queue a render pass", "AddNode"),
    0xB9A120: (0xB9A3B6, "Rendering", "Advance render batches", "RenderNextRenderPass"),
    0xB9F6A0: (0xB9F77D, "Scene", "Check lighting bounds", "ShadowSceneLight::ParseObjectAddRadius"),
    0xC03230: (0xC0325B, "Rendering", "Find a texture by index", "GetTextureByIndex"),
    0xC382B0: (0xC384E1, "Scene", "Test visibility bounds", "TestSphereBox"),
    0xC4EE90: (0xC4F06F, "Scene", "Cull scene objects", "BSCullingProcess::Process"),
    0xD16300: (0xD16C48, "Physics", "Trace a physics ray", "hkp3AxisSweep::castRay"),
    0xE6FBB0: (0xE6FD9B, "Rendering", "Position a model", "NiDX9Renderer_SetModelTransform"),
    0xE72C20: (0xE72CE4, "Rendering", "Check GPU skinning", "NiDX9Renderer_IsHardwareSkinned"),
    0xE74840: (0xE74A31, "Rendering", "Draw geometry", "Renderer::DrawGeometry"),
    0xE812F0: (0xE81419, "Rendering", "Prepare shader and mesh data", "PrepareShaderAndStreams"),
    0xE826D0: (0xE82959, "Rendering", "Prepare shader values", "ConfigureShaderConstantMap"),
    0xE890C0: (0xE891F0, "Rendering", "Configure texture sampling", "SetSamplerState"),
    0xE90B10: (0xE90C69, "Rendering", "Look up texture data", "GetTextureData"),
}

MODULES = {
    "omv.dll": ("Graphics", "Oh My Vegas"),
    "d3d9.dll": ("Graphics", "Direct3D 9"),
    "winevulkan.dll": ("Graphics", "Vulkan translation"),
    "winevulkan.so": ("Graphics", "Vulkan translation"),
    "libvulkan_radeon.so": ("Graphics", "Radeon Vulkan driver"),
    "psycho_engine_fixes.dll": ("Plugins", "Psycho Engine Fixes"),
    "nvse_1_4.dll": ("Plugins", "Script extender"),
    "atom.dll": ("Plugins", "Atom"),
    "dsound.dll": ("Audio", "DirectSound"),
}


@dataclass
class Mapping:
    start: int
    end: int
    executable: bool
    path: str
    inode: int
    device: str
    base: int

    @property
    def name(self):
        return self.path.rsplit("/", 1)[-1]


def read_maps(text):
    """Read proc maps, including Wine's anonymous code following a PE header."""
    rows = []
    for line in text.splitlines():
        region, perms, offset, device, inode, *rest = line.split(None, 5)
        start, end = (int(part, 16) for part in region.split("-"))
        path = rest[0] if rest else ""
        base = start - int(offset, 16)
        if rows and not path and start == rows[-1].end and "x" in perms:
            prev = rows[-1]
            if prev.executable and prev.name.lower().endswith((".dll", ".exe")):
                path, base = prev.path, prev.base
        rows.append(Mapping(start, end, "x" in perms, path, int(inode), device, base))
    return rows


def executable_hash(folder, maps):
    """Check the actual mapped image, including for older local recordings."""
    for row in maps:
        if row.name.lower() != "falloutnv.exe" or row.start != row.base or not row.inode:
            continue
        path = Path(row.path)
        try:
            if not path.is_absolute() or not path.is_file():
                continue
            info = path.stat()
            dev = tuple(int(n, 16) for n in row.device.split(":"))
            if (info.st_ino == row.inode and info.st_mtime <= (folder / "maps.txt").stat().st_mtime
                    and (os.major(info.st_dev), os.minor(info.st_dev)) == dev):
                return psycho_env.sha256(path)
        except (OSError, AttributeError):
            continue
    return None


class Symbols:
    """Resolve only executable mappings. Unknown module offsets stay unsymbolized."""

    def __init__(self, maps, verified, warnings):
        self.maps = maps
        self.starts = [m.start for m in maps]
        self.frames = []
        self.ids = {}
        self.verified = verified
        self.functions = {}
        units = psycho_env.default_repo_root() / ".research/fnv_decomp/build/units.json"
        if verified:
            try:
                data = json.loads(units.read_text(encoding="utf-8"))
                if "1.4.0.525" not in data["note"]:
                    raise ValueError("Wrong engine build")
                for unit in data["units"]:
                    for fn in unit["functions"]:
                        start = int(fn["address"], 16)
                        symbol = fn["symbol"].split("@@")[0].lstrip("?")
                        label = symbol.split("@")[0]
                        group = "Engine"
                        if unit["source"].endswith("/tesscriptfunctions.cpp") and (
                            symbol.endswith("@Script") or label.startswith(("Script_", "Cmd_"))
                        ):
                            group = "Scripts"
                            label = label.removeprefix("Script_").removeprefix("Cmd_")
                            label = label.removesuffix("Function").removesuffix("_Execute")
                        self.functions[start] = (start + fn["size"], group, label, symbol)
            except (OSError, ValueError, KeyError, TypeError):
                self.functions.clear()
                warnings.append("Optional decompilation index unavailable. Using built-in engine names.")
            self.functions.update(ENGINE)
        else:
            warnings.append("Unverified game image. Engine names and script markers are disabled.")
        self.addresses = sorted(self.functions)

    def resolve(self, ip, dso, caller):
        # A saved return PC can point just past the end of its caller.
        address = ip - int(caller)
        pos = bisect_right(self.starts, address) - 1
        m = self.maps[pos] if pos >= 0 and address < self.maps[pos].end else None
        if m and not m.executable:
            return None
        name = m.name if m else ""
        if not name and dso and not dso.startswith(("perf-", "[")):
            name = dso
        if not name:
            return None
        module = name.lower()
        group, label = MODULES.get(module, ("Plugins" if module.endswith(".dll") else "System", name))
        symbol, base = "", None
        if module == "falloutnv.exe":
            group, label = "Engine", "Other game code"
            slot = bisect_right(self.addresses, address) - 1
            if slot >= 0:
                start = self.addresses[slot]
                end, category, title, technical = self.functions[start]
                if address < end:
                    group, label, symbol, base = category, title, technical, start
        elif module in {"kernel32.dll", "kernelbase.dll", "ucrtbase.dll", "ntdll.dll"}:
            group = "System"
        key = (name, base, m.base if m else None)
        if key not in self.ids:
            self.ids[key] = len(self.frames)
            self.frames.append(dict(name=label, group=group, module=name, symbol=symbol,
                                    address=base, image=m.base if m else None))
        return self.ids[key]


HEADER = re.compile(r"^\s*(\d+)\s+(\d+)\.(\d+):\s+(\d+)\s*$")
FRAME = re.compile(r"^\s*([0-9a-fA-F]+)\s+\((.*)\)\s*$")


def read_stacks(path):
    """Parse perf script -F tid,time,period,ip,dso. Refuse silently shifted stacks."""
    header = None
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            match = HEADER.match(line)
            if match:
                if header is not None:
                    if not frames:
                        raise ValueError(f"Empty stack before line {number}")
                    yield (*header, frames)
                tid, sec, sub, period = match.groups()
                header = (int(sec) * 10**9 + int(sub[:9].ljust(9, "0")), tid, int(period))
                frames = []
                continue
            match = FRAME.match(line)
            if header is None or not match:
                raise ValueError(f"Unsupported perf stack format at line {number}")
            frames.append((int(match[1], 16), match[2].rsplit("/", 1)[-1]))
    if header is None or not frames:
        raise ValueError("Missing CPU samples or incomplete final stack.")
    yield (*header, frames)


def samples(folder, symbols, warnings):
    rows = []
    clipped = 0
    symbols.frames.append(dict(name="Unresolved instruction", group="Unknown",
                               module="Unknown", symbol="", address=None, image=None))
    for stamp, tid, period, stack in read_stacks(folder / "stacks.txt"):
        ids, ips = [], []
        for ip, dso in stack:
            index = symbols.resolve(ip, dso, bool(ids))
            if index is None and ids:
                clipped += int(ip != 0)
                break  # Never join two pieces across a broken frame chain.
            ids.append(index or 0)
            ips.append(ip)
        rows.append([stamp, tid, period, ids, ips])
    rows.sort(key=lambda row: row[0])
    origin = rows[0][0]
    for row in rows:
        row[0] = (row[0] - origin) / 10**9
    if clipped:
        warnings.append(f"{clipped:,} call chains stopped at an unverified caller.")
    return rows


def summarize(rows, symbols):
    """Return self and inclusive CPU counts, retaining one vote per stack per function."""
    direct, inclusive, pcs, paths, scripts = (Counter() for _ in range(5))
    seconds = defaultdict(lambda: defaultdict(int))
    operations = defaultdict(Counter)
    for stamp, _, _, ids, ips in rows:
        direct[ids[0]] += 1
        inclusive.update(set(ids))
        pcs[(ids[0], ips[0])] += 1
        paths[tuple(reversed(ids))] += 1
        tick = seconds[int(stamp)]
        tick["samples"] += 1
        operation = next((i for i in ids if symbols.frames[i]["group"] == "Scripts"), None)
        if operation is not None:
            tick["script_stacks"] += 1
            scripts[operation] += 1
            operations[int(stamp)][operation] += 1
        if symbols.verified and 0x5A90B0 <= ips[0] < 0x5A9137 and ips[1:5] == [
            0x5CA1E6, 0x5CA7BA, 0x5E16DF, 0x5E101F
        ]:
            tick["on_hit_with_lookup"] += 1
        if symbols.verified and 0x4555C1 in ips[1:]:
            tick["exterior_scripts"] += 1
    for second, counts in operations.items():
        seconds[second]["script_operations"] = dict(counts)
    return dict(samples=len(rows), self_samples=direct, inclusive_samples=inclusive,
                innermost_scripts=scripts, per_second=dict(seconds),
                top_instructions=[dict(frame=i, ip=ip, count=n) for (i, ip), n in pcs.most_common(100)],
                top_paths=[dict(frames=path, count=n) for path, n in paths.most_common(50)])


def thread_summary(session, rows):
    counts = Counter(row[1] for row in rows)
    threads = {}
    for tid, n in counts.most_common():
        before, after = (session.get(key, {}).get(tid, {}) for key in ("start", "end"))
        thread = {"name": after.get("name", before.get("name", "Thread")), "samples": n}
        for key in ("cpu_ns", "runqueue_ns"):
            if key in before and key in after and after[key] >= before[key]:
                thread[key] = after[key] - before[key]
        threads[tid] = thread
    return threads


def write_report(path, content):
    """Replace only a complete report, never a partial file or symlink target."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf-8") as tmp:
        tmp.write(content)
    Path(tmp.name).replace(path)


def build_report(folder, output):
    """Write machine-readable samples and a standalone interactive HTML report."""
    session = json.loads((folder / "session.json").read_text(encoding="utf-8"))
    pid = str(int(session["pid"]))
    warnings = []
    maps_path = folder / "maps.txt"
    maps = read_maps(maps_path.read_text(encoding="utf-8", errors="replace")) if maps_path.exists() else []
    digest = session.get("exe_sha256") if "exe_sha256" in session else executable_hash(folder, maps)
    verified = digest == FNV and any(m.start == 0x400000 and m.name.lower() == "falloutnv.exe" for m in maps)
    if not maps:
        warnings.append("Memory map unavailable. Only recorded module names can be shown.")
    symbols = Symbols(maps, verified, warnings)
    rows = samples(folder, symbols, warnings)
    main = [r for r in rows if r[1] == pid]
    if not main:
        warnings.append("No main-thread samples. Showing the busiest recorded thread.")
    threads = thread_summary(session, rows)
    devices = defaultdict(list)
    for sample in session.get("gpu_busy_percent", []):
        for device, value in sample.items():
            if device != "t" and isinstance(value, (int, float)) and 0 <= value <= 100:
                devices[device].append(value)
    for filename in ("record.log", "decode.log"):
        log = folder / filename
        if log.is_file() and re.search(r"\b(lost|dropped)\b", log.read_text(errors="replace"), re.I):
            warnings.append(f"Possible sample loss. Inspect {filename}.")
    report = dict(pid=pid, verified=verified, started=session.get("started"),
                  duration=max(float(session.get("seconds", 0)), rows[-1][0] + 0.000001),
                  frequency=session.get("hz"), frames=symbols.frames, threads=threads,
                  gpu={key: median(values) for key, values in devices.items()},
                  warnings=warnings, main=summarize(main, symbols), samples=rows)
    template = Path(__file__).resolve().parents[1] / "templates/profile.html"
    data = json.dumps(report, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    page = template.read_text(encoding="utf-8").replace("__PROFILE_DATA__", data.replace("<", r"\u003c"))
    output.mkdir(parents=True, exist_ok=True)
    write_report(output / "profile.json", data)
    write_report(output / "profile.html", page)
    print(f"{len(rows):,} user CPU samples across {len(threads)} threads. Main thread {len(main):,}.")
    if report["main"]["innermost_scripts"]:
        peak, stats = max(report["main"]["per_second"].items(), key=lambda t: t[1].get("script_stacks", 0))
        frame, count = max(stats["script_operations"].items(), key=lambda t: t[1])
        print(f"Busiest script second {peak}-{peak + 1}s. "
              f"{stats['script_stacks']:,} of {stats['samples']:,} main samples include scripts. "
              f"Top operation {symbols.frames[frame]['name']} ({count:,}).")
    for message in warnings:
        print(message)
    if main:
        for i, n in report["main"]["self_samples"].most_common(6):
            print(f"{100*n/len(main):6.2f}% self  {symbols.frames[i]['name']}")
        if verified:
            hits = sum(t["on_hit_with_lookup"] for t in report["main"]["per_second"].values())
            print(f"OnHitWith action lookup {hits:,} samples ({100*hits/len(main):.3f}% of main).")
    print((output / "profile.html").resolve())
    print((output / "profile.json").resolve())
