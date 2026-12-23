<p align="center">
  <img src="docs/images/banner-strip.png" alt="OpenAppPacker — Open-Source Windows Application Packer" width="880">
</p>

<p align="center">
  <a href="https://github.com/Asphaleia/OpenAppPacker/releases"><img src="https://img.shields.io/badge/release-v0.1.0-brightgreen.svg" alt="Latest release: v0.1.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-blue.svg" alt="Licence: MIT"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20x64%20%7C%20x86-lightgrey.svg" alt="Platforms: Windows x64 and x86">
  <img src="https://img.shields.io/badge/.NET%20Framework-4.8-512BD4.svg" alt="Front ends need .NET Framework 4.8">
  <img src="https://img.shields.io/badge/stub-C11-informational.svg" alt="Stub written in C11">
</p>

# OpenAppPacker

OpenAppPacker is an open-source Windows application packer. It takes a normal Windows program — the executable, the DLLs and data files it needs, and the registry values it expects — and builds a single self-contained `.exe`. When that executable runs, the program sees its files and registry keys where it looks for them: a virtual file system and a virtual registry served from memory by a small C11 stub, with nothing extracted to disk and the machine's real files and registry left untouched.

It is for developers who want to ship a Windows application as one file, run a tool on machines they do not control without leaving files and keys behind, or produce packed builds from a script or CI. A WinForms desktop app and a command-line tool edit the same `.oaproj` project and, in the same build, produce byte-identical output.

It is a packaging tool, not a protection suite: no obfuscation, no instruction virtualisation, no licence enforcement, no debugger detection. The stub is user-mode only — no driver, no service, no injection into foreign processes. OpenAppPacker aims to make an application self-contained, not unanalysable.

## Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [Download](#download)
- [Quick Start](#quick-start) — [Desktop App](#the-desktop-application), [Command Line](#command-line), [Project Files](#project-files), [Stub Selection](#stub-selection)
- [How It Works](#how-it-works) — [Launch Modes](#launch-modes), [Design Invariants](#design-invariants)
- [Limits and Behaviour](#limits-and-behaviour)
- [Building from Source](#building-from-source) — [Repository Layout](#repository-layout), [Releasing](#releasing)
- [Testing](#testing)
- [Licence and Third-Party Notices](#licence-and-third-party-notices)
- [Contributing](#contributing)
- [Licence](#licence)

## Screenshots

The desktop application (`OpenAppPacker.exe`, WinForms) edits one project on seven pages and packs it in process.

<p align="center"><img src="docs/images/screenshot-file-system.png" width="860" alt="OpenAppPacker File system page: source executable, output file, custom command line and the virtual file tree of a packed Windows application"></p>
<p align="center"><em><strong>File System</strong> — the payload, the output path, an optional command line, and the files and folders the packed program sees at virtual paths.</em></p>

<p align="center"><img src="docs/images/screenshot-registry.png" width="860" alt="OpenAppPacker Registry page: virtual registry values under HKEY_LOCAL_MACHINE with a 32-bit and 64-bit view selector"></p>
<p align="center"><em><strong>Registry</strong> — seed, import or hide keys and values; with write virtualisation on, the real hive is never touched.</em></p>

<p align="center"><img src="docs/images/screenshot-build-options.png" width="860" alt="OpenAppPacker Build options page: runtime and container flags for virtual writes, compression and the inflated-entry cache"></p>
<p align="center"><em><strong>Build Options</strong> — runtime and container flags: share the virtual environment, debug log, hide virtual files, virtualise writes, compress, cache, allow a packed input.</em></p>

<p align="center"><img src="docs/images/screenshot-program-icon.png" width="860" alt="OpenAppPacker Program icon page: keep the source program's icon or choose a custom .ico for the packed executable"></p>
<p align="center"><em><strong>Program Icon</strong> — keep the source icon, or replace the icon Explorer, the taskbar and Alt-Tab show.</em></p>

<p align="center"><img src="docs/images/screenshot-version-info.png" width="860" alt="OpenAppPacker Version info page: file and product version, description, copyright, trademark, company and internal name fields"></p>
<p align="center"><em><strong>Version Info</strong> — replace the version resource the packed executable reports to Windows.</em></p>

<p align="center"><img src="docs/images/screenshot-splash-screen.png" width="860" alt="OpenAppPacker Splash screen page: a PNG shown while the packed application starts, with a hold time and hide-on-window option"></p>
<p align="center"><em><strong>Splash Screen</strong> — a PNG shown while the payload starts, held for a set time or closed on its first window.</em></p>

<p align="center"><img src="docs/images/screenshot-build-log.png" width="860" alt="OpenAppPacker Build log page: entries embedded, registry values, compression and the finished output of a build"></p>
<p align="center"><em><strong>Build Log</strong> — what the build embedded, compressed and wrote, with severity filters, copy and export.</em></p>

## Features

### Virtual File System

- Embedded files, folders and DLLs appear at the paths the program expects. The payload itself is embedded at `C:\<basename>` unless `--input <vpath>=<path>` places it elsewhere.
- Root tokens expand in virtual paths: `<ExeDir>`, `<SystemDrive>`, `<UserProfile>`, `<AllUsers>`, `<ProgramFiles>` and `<ProgramFilesX86>`. Embedded files under `<ExeDir>` map to `C:\...`.
- **Write virtualisation** (`--virtualize-writes`, header bit 0): writes, deletes, renames and directory changes go to the in-process store, and the real files stay as they were.
- **Virtual delete** (`--vdelete <path>`, `--vdelete-key <hive\key>`, `--vdelete-value <hive\key#name>`): hide files, directories, registry keys or single values without removing them from the machine.
- **Compression**: DLL and data entries of at least 1 KiB, only when the compressed form is smaller and only up to 256 MiB logical size. `--compress[=dll,file,data,all,none]`; the payload and the splash image are never compressed.
- **Inflated-entry cache** (`--cache-uncompressed`, `--cache-dir <path>`): each compressed entry is inflated once per user and reused, validated by size and SHA-256 and capped at 256 MiB LRU. Off by default; the default directory is `%LOCALAPPDATA%\OpenAppPacker\cache`. This is the one opt-in place where payload-derived bytes are written to disk.
- **Hidden names** (`--hide-virtual-files`, bit 2): standard file dialogs omit names that exist only in the store.

### Registry

- `--reg <key>[#name]=<TYPE>:<data>` seeds one value (repeatable). Eleven registry value types are carried end to end: `REG_NONE`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_MULTI_SZ`, `REG_DWORD`, `REG_DWORD_BIG_ENDIAN`, `REG_QWORD`, `REG_BINARY`, `REG_RESOURCE_LIST`, `REG_FULL_RESOURCE_DESCRIPTOR` and `REG_RESOURCE_REQUIREMENTS_LIST` (binary data in hex, spaces allowed).
- With write virtualisation on, registry writes are redirected into the in-process store and the real hive is untouched.
- Change notification is implemented for store keys, including one-shot and subtree watches.
- The desktop app imports whole keys and `.reg` files and switches between the 32-bit and 64-bit registry view.

### Packaging Options

- **Two launch modes**: inline inside the stub process (the default) or as its own virtual process (`--run-as-virtual-exe`, bit 4). `--share-virtual-environment` (bit 5) lets a child the payload starts join the parent's virtual environment and shared live file layer.
- **Command line override** (`--cmdline "<text>"`) with the tokens `<OriginalCmdLine>`, `<ExeDir>`, `<ExePath>`, `<ExeName>`, `<TempDir>` and `<SystemDir>`, expanded at launch. Unknown tokens are left literally.
- **Debug log** (`--debug-log`, bit 1): the packed executable writes a bounded, timestamped log to `%TEMP%\openapppacker-<pid>.log` (capped at 4 MiB).
- **Packed or encrypted payloads are refused** before the stub is read, with a message naming what was detected and why. `--allow-packed-input` (or `Options/AllowPackedInput`) overrides the refusal, and the log records both the detection and the override.
- `--stub <path>` names a stub explicitly and `--verbose` prints extra detail (version fields, container summary).

### Version, Icon and Splash Screen

- `--icon <path.ico>` replaces the executable's icon.
- `--version <field>=<value>` sets one version resource string (repeatable): `FileDescription`, `FileVersion`, `ProductVersion`, `ProductName`, `LegalCopyright`, `LegalTrademarks`, `OriginalFilename`, `CompanyName`, `InternalName`.
- `--splash <image.png>` shows a PNG while the payload starts, `--splash-time <s>` holds it for whole seconds (0–3600, default 2; 0 keeps it until exit) and `--splash-hide-on-window` closes it when the payload shows its first window. PNG decoding in the stub is this project's own code.

### Build Log

- The desktop app's Build log page lists what the build embedded, compressed and wrote, with severity filters, copy, export and clear.
- The CLI prints one `error: ...` line for an expected failure — no stack traces — and returns exit code `0` on success, `1` for a usage or tool error, `2` when the pack failed.

### Snapshots

- The **Snapshots** menu captures a system snapshot (`.oasnap`) before an installer runs and another after it, then compares them. **Build Project From Snapshot Comparison** turns the difference into a project: files that appeared under Program Files, Program Files (x86), User Profile, All Users or Windows, plus registry keys and values added.
- Scope defaults to what a Windows installer writes to: `%ProgramW6432%`, `%ProgramFiles(x86)%`, `%LOCALAPPDATA%`, `%APPDATA%`, `%CommonProgramW6432%`, `HKLM\Software`, `HKCU\Software` and `HKCU\Software\Classes`, each to six levels with entry ceilings. Anything skipped or cut short is recorded with its reason, so a snapshot never claims more coverage than it has.
- Files are recorded by path, size and last-write time only; registry values up to 1 KiB carry their raw bytes so a diff can recreate them.

### CLI and GUI Parity

- `OpenAppPackerCLI.exe` provides `pack`, `info`, `--help` and `--version`. `info` prints the container version, header flags, every entry, every registry value and the splash timing.
- `OpenAppPacker.exe` links the same `OpenAppPacker.Packing.dll` and packs in process; nothing is handed to a separate packer executable.
- A hidden `--pack-project <file.oaproj> [--output] [--log]` switch packs one project headlessly and is what the gate uses, so the two front ends are exercised against each other.
- The same project packed through either front end is byte-identical in the same build.

### 32-bit and 64-bit Payloads

- Stub bitness follows the payload: an x64 payload gets the x64 stub, a 32-bit payload the x86 build.
- Packed image caps: x64 1 TiB, x86 1 GiB. The 32-bit stub refuses a larger image before mapping it, and the packer mirrors both numbers.

## Download

Releases are published on the [OpenAppPacker releases page](https://github.com/Asphaleia/OpenAppPacker/releases). The current line is **0.1.0**; each release is a GitHub pre-release with auto-generated notes, an `OpenAppPacker-<version>-win.zip` asset and a `.sha256` sidecar. The zip holds fourteen files:

| In the Zip | What It Is |
|---|---|
| `OpenAppPacker.exe` | WinForms desktop front end |
| `OpenAppPackerCLI.exe` | command-line front end (`pack`, `info`, `--help`) |
| `OpenAppPacker.Packing.dll` | the packing library both front ends load |
| `stub\cagent.exe` | 64-bit stub |
| `stub\clr_bootstrap.dll` | 64-bit CLR host bootstrap, embedded automatically for managed payloads |
| `stub\x86\cagent.exe` | 32-bit stub |
| `stub\x86\clr_bootstrap.dll` | 32-bit CLR host bootstrap, embedded automatically for managed payloads |
| `OpenAppPacker.exe.config` | desktop app runtime configuration, generated beside the exe |
| `OpenAppPackerCLI.exe.config` | command-line runtime configuration, generated beside the exe |
| `README.md`, `README.txt` | this documentation and the release README |
| `LICENSE`, `THIRD-PARTY-NOTICES.md`, `OFL-Inter.txt` | licence and third-party notices |

**Requirements**

- Windows 10 or 11, x64.
- .NET Framework 4.8, which ships with Windows 10 and 11, for the GUI and the CLI.
- Nothing more for a packed application: the stub links the MSVC C runtime statically, so a packed executable has no runtime dependency.

## Quick Start

### The Desktop Application

1. Start `OpenAppPacker.exe`.
2. On **File system**, choose the **Source executable** and an **Output file**, then add the files and folders the program needs with **Add files...**, **Add folder** or **Import folder...**. Tick **Use a custom command line** to replace the payload's command line.
3. On **Registry**, tick **Use registry** and use **Import key...** or **Import .reg file...**, or add values by hand. The view selector switches between the 32-bit and 64-bit registry view.
4. On **Build options**, tick **Treat all file system and registry writes as virtual** for write virtualisation, **Compress files stored in the package** for compression, and any other runtime flag. **Run in a virtual environment** is the fallback for a payload that will not start inline.
5. Optionally set the **Program icon**, **Version info** and **Splash screen**.
6. Press **Build** and read the **Build log**. **Save** writes the project to a `.oaproj` file.

### Command Line

```
OpenAppPackerCLI.exe pack <project.oaproj> [-o <out.exe>] [--stub <cagent.exe>] [--compress] [--verbose]
OpenAppPackerCLI.exe pack --input <exe> --output <exe> [options]
OpenAppPackerCLI.exe info <packed.exe>
OpenAppPackerCLI.exe --help
OpenAppPackerCLI.exe --version
```

`--help` is the authoritative option list. `--exe` and `--out` are aliases for `--input` and `--output`; `-i` and `-o` are short forms. The direct form takes `--file`, `--dll`, `--reg`, `--vdelete`, `--vdelete-key`, `--vdelete-value`, `--icon`, `--version`, `--splash`, `--splash-time`, `--splash-hide-on-window`, `--cmdline`, `--virtualize-writes`, `--debug-log`, `--hide-virtual-files`, `--cache-uncompressed`, `--cache-dir`, `--run-as-virtual-exe`, `--share-virtual-environment`, `--allow-packed-input`, `--compress[=list]`, `--stub` and `--verbose`.

```bat
OpenAppPackerCLI.exe pack app.oaproj -o C:\out\app-packed.exe --stub stub\x86\cagent.exe

OpenAppPackerCLI.exe pack --input C:\build\app.exe --output C:\out\app-packed.exe ^
    --file "C:\data\config.ini=C:\build\config.ini" ^
    --reg "HKLM\Software\Acme#Greeting=REG_SZ:hello" --virtualize-writes

OpenAppPackerCLI.exe info C:\out\app-packed.exe
```

### Project Files

`pack <project.oaproj>` reads the same XML the GUI writes: an `<OpenAppPackerProject>` with `Application`, `Options`, `VersionInformation`, `Icon`, `SplashScreen`, `FileSystem` and `Registry` sections. Paths are resolved against the project file's directory. The payload is embedded at `C:\<basename>`; embedded files under `<ExeDir>` map to `C:\...`, and `<SystemDrive>`, `<UserProfile>`, `<AllUsers>`, `<ProgramFiles>` and `<ProgramFilesX86>` expand to their real roots. `-o` defaults to the project's `OutputExe`, else `<input>.packed.exe` beside the input.

The project's `Options` elements select the container header flags: `AllChangesAreVirtual`, `EnableDebugLog`, `HideVirtualFilesFromFileDialog`, `CacheUncompressedFiles`, `RunAsVirtualExe` and `ShareVirtualEnvironmentWithChildProcesses` (default true). `CacheDirectory` is written as its own container entry (kind 9) when caching is on; `AllowPackedInput` opts into packing a payload detected as packed.

The reader treats a project as hostile input: DTDs are prohibited, files over 32 MiB are refused before parsing, the schema version is checked, and every typed element is parsed strictly. A failure names the file, the element and the expected value.

### Stub Selection

A pack needs a stub. The front ends look, in order, at `--stub`, then the `CAOP_CAGENT_DIR` environment variable, then beside the executable for the stub that matches the payload (`stub/x86/cagent.exe` or `stub32/cagent.exe` for a 32-bit payload; `stub/x64/cagent.exe`, `cagent.exe`, `stub/cagent.exe` or `Stub/cagent.exe` for a 64-bit one), then the `Stub/build` (or `Stub/build32` for a 32-bit payload) tree above it. When none is found the error names every path searched and the command that builds the stub. Stub bitness follows the payload.

## How It Works

A packed executable is the stub (`cagent.exe`) with a container appended to it. At launch the stub maps its own file, reads the container, builds an in-process virtual file system and registry, and starts the payload — inline in the same process by default. File and registry APIs are answered by user-mode detours in `ntdll`/`advapi32`: a path or key the store knows is served from memory, everything else falls through to the real system.

The container format is defined by `Stub/include/cagent/container_read.h`; the C# writer in `Packer/Container/` mirrors it. The header is 24 bytes — magic `CAGP`, version 1 or 2, entry count, registry count, payload index and a flag word. Entries are EXE, DLL, data file, splash image, delete file, delete key, delete value, command line and cache directory. Data blocks are 8-byte aligned relative to the container start and the image ends with a `CAGE` marker and total length. Registry values carry a raw type plus a byte blob; compressed entries are zlib streams.

| Bit | Flag | What It Does |
|---:|---|---|
| 0 | Virtualize Writes | writes, deletes, renames and directory changes go to the store |
| 1 | Debug Log | the stub writes `%TEMP%\openapppacker-<pid>.log`, bounded and timestamped |
| 2 | Hide Virtual Files | standard file dialogs omit store-only names |
| 3 | Cache Inflated Entries | inflated entries are cached in the chosen directory or the default |
| 4 | Run as Virtual Exe | the payload runs as its own virtual process |
| 5 | Share Environment | a child the payload starts joins the parent's virtual environment |

The reader masks flag bits it does not know, so an older stub ignores a newer option instead of failing. A flag-bearing or compressed pack is container version 2.

### Launch Modes

- **Inline (default).** The payload is mapped into the stub process by a manual mapper; module, PEB and loader hooks answer identity questions with the payload's path. TLS callbacks and unwind registration are handled; managed payloads are hosted through a CLR host.
- **Run as virtual exe (bit 4).** The packed executable re-executes itself suspended and hands the child the packed image and expanded command line through a one-shot pagefile-backed section. The child adopts a native payload as its loader main module. No thread is created in another process and no handle is inherited for this.
- **Share environment (bit 5).** When the payload starts a child whose image is one of the container's own EXE entries, that child is another copy of the stub: it rebuilds the container, replays a snapshot of the parent's registry and tombstones, and joins the parent's live file arena by a 64-bit environment id drawn from the OS random source.

  The live arena is one named pagefile-backed section per environment (default 32 MiB, from 256 KiB to 256 MiB; `CAG_SHARE_ARENA_MB` lowers it for a run) with a fixed header, a 2048-entry table and a size-class free-list arena of 20 classes from 64 B to 32 MiB. Every cross-process address is a u32 byte offset, never a pointer, and a generation counter lets a holder re-anchor after a move. A path resolves tombstone → store → live layer → real disk. When the arena or the name table is full, the operation fails closed with `STATUS_DISK_FULL` and one log line: nothing falls back to disk. The registry stays a snapshot; file bytes and file metadata are live in both directions.

  Attaching is narrow and fail-open: only the container's own EXE entries, never the built-in deny list (`conhost`, `dllhost`, `rundll32`, `WerFault`, `csrss`, `smss`), and any hand-off that cannot be built falls back to the caller's own `CreateProcess` untouched. `CREATE_SUSPENDED`, `STARTUPINFOEX` attribute lists and the caller's exit code all survive the re-exec.

The spawn chain is bounded per run at `CAG_SPAWN_MAX_DEPTH` (8) hand-offs; the counter travels in the hand-off and a process started outside one begins again at depth 0.

### Managed Payloads

A managed (.NET) payload is hosted through a CLR host. When the payload carries a CLR header, the packer embeds `clr_bootstrap.dll` at `Z:\clr_bootstrap.dll` automatically; it ships beside each stub (`stub\clr_bootstrap.dll` for x64, `stub\x86\clr_bootstrap.dll` for x86). Set `CAOP_CLR_BOOTSTRAP` to override the path the packer reads. A package that already embeds an entry at `Z:\clr_bootstrap.dll` or `C:\clr_bootstrap.dll` keeps its own copy; if no bootstrap is found the pack fails naming every path searched.

### Design Invariants

These are standing constraints; a change that breaks one is a different product.

- **No payload bytes on disk.** Embedded entries and anything a payload writes into the virtual store stay in memory. The single exception is the opt-in inflated-entry cache above, off by default. This is why the shared file layer is a memory arena and not a sandbox directory.
- **No injection into foreign processes.** No `CreateRemoteThread`, `WriteProcessMemory`, `NtWriteVirtualMemory` or `QueueUserAPC`. A child that needs our code running is our own stub, re-executed. The child is attached with a named hand-off object, never by writing into it.
- **No kernel component.** The product is user-mode only: no driver, no service, no minifilter.
- **No forged trust.** No code fakes `WinVerifyTrust` or catalog results. The stub does not import the verifier; signature questions about a virtual file are answered by the real API over real bytes.
- **No protection features.** No obfuscation, no anti-dump, no licence enforcement, no debugger detection. A packed application is meant to be self-contained, not unanalysable.

## Limits and Behaviour

Stated plainly, because a packaging tool should not oversell what it can hide.

- **Packed image size** is capped per architecture: x64 1 TiB, x86 1 GiB. The 32-bit stub refuses a larger image before mapping it, because a 32-bit process cannot map it and offset arithmetic would wrap. The packer mirrors both numbers and refuses a pack the stub could not map. The C# writer itself builds the image in one `byte[]`, a 2 GiB structural limit of the writer.
- **Compression** applies to DLL and data entries of at least 1 KiB, only when the compressed form is smaller, and only up to 256 MiB logical size; a larger entry is stored raw. Payload and splash are never compressed.
- **Kernel-visible process name.** A process created from the stub has the stub as its kernel image, so `EPROCESS.ImageFileName` and other cross-process queries name `cagent.exe`. Every user-mode identity route (module path, PEB, loader list, PSAPI, Toolhelp, version resource, self-read) reports the payload. There is no user-mode way to change the kernel image name.
- **Direct syscalls and kernel consumers** bypass the user-mode detours: an application that issues its own syscalls, or a driver, sees the real machine. Closing that would need a kernel component, which is out of scope.
- **ACLs and the read-only attribute** are not evaluated for a redirected open: a virtual write succeeds even where the real file's ACL would deny it, and the real file stays untouched.
- **Only the registered root (`C:`)** is overlaid; a write to another volume is a real write.
- **The store is per-process and memory-backed.** Redirecting very large files costs memory, and the shared file arena caps what can be shared live.
- **Registry limits.** Security descriptors are not emulated: a purely virtual key has no stored descriptor. `REG_LINK` values are skipped (a virtual store cannot resolve a link target). A hive root's own open stays the real handle, deliberately, so root-level enumeration lists the machine's keys; writes on the root are still virtual. Change notification is implemented for store keys, including one-shot and subtree watches; a notification armed with an APC and no event returns `STATUS_NOT_IMPLEMENTED`.
- **Managed payloads** have no mapped EXE image to adopt, so a managed application that asks for its own module identity sees the host process. **Signed payloads:** verification of the stored file at its virtual path is real, but a payload that verifies its own running image sees the unsigned stub.
- **Registry is a snapshot across a spawn.** A registry value the parent writes after starting a child is not visible to that child; file writes are.
- **Elevated launches, token-changing launches** (`CreateProcessAsUserW`, `CreateProcessWithTokenW`, `CreateProcessWithLogonW`) and out-of-process COM activation are not intercepted; those children run untouched.

## Building from Source

**Prerequisites**

- Windows 10 or 11, x64.
- Visual Studio 2022 C++ toolset with CMake 3.20 or newer and PowerShell (the stub build prefers the `Visual Studio 17 2022` CMake generator and falls back to CMake's default generator on a host with a newer Visual Studio).
- The .NET SDK (the release workflow pins `10.0.x`); the three C# projects target `net48`, and the SDK restores the reference assemblies package when the targeting pack is not installed.
- git-bash to run the acceptance gate.

All commands run from the repository root. The stub build resolves its own directory, so it works from anywhere:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File Stub\build.ps1 -Arch x64
powershell -NoProfile -ExecutionPolicy Bypass -File Stub\build.ps1 -Arch Win32
```

`Stub\build.ps1 -Clean` removes the build tree first.

```bash
dotnet build Packer/Packer.csproj -c Release
dotnet build OpenAppPackerCLI/OpenAppPackerCLI.csproj -c Release
dotnet build OpenAppPacker/src/OpenAppPacker/OpenAppPacker.csproj -c Release
```

Outputs:

| Tree | Output |
|---|---|
| Stub x64 | `Stub/build/bin/Release/cagent.exe`, `Stub/build/lib/Release/cag_stub.lib` |
| Stub x86 | `Stub/build32/bin/Release/cagent.exe`, `Stub/build32/lib/Release/cag_stub.lib` |
| Packer | `Packer/bin/Release/net48/OpenAppPacker.Packing.dll` |
| CLI | `OpenAppPackerCLI/bin/Release/net48/OpenAppPackerCLI.exe` |
| GUI | `OpenAppPacker/src/OpenAppPacker/bin/Release/net48/OpenAppPacker.exe` |

A warm build is expected to report 0 warnings. A cold clone can print the C# compiler's CS1668 notice about a `LIB` environment path; that is environmental and the gate accounts for it separately.

The stub's own mechanical check — no pack-time symbols in `cag_stub.lib`, and `cagent.exe` importing only `advapi32.dll,gdi32.dll,kernel32.dll,ntdll.dll,user32.dll` — can be run on its own:

```bash
cmake --build Stub/build  --config Release --target verify_split
cmake --build Stub/build32 --config Release --target verify_split
```

### Repository Layout

```
Stub/               C11   cag_stub.lib and cagent.exe — everything that runs in a packed program
Packer/             C#    OpenAppPacker.Packing.dll — container writer and PE resource rewriter
OpenAppPackerCLI/   C#    console front end (pack, info, --help), links Packer
OpenAppPacker/      C#    WinForms front end, links Packer and packs in process
tools/gate/         the acceptance gate (verify-all.sh) and its fixtures
tools/release/      local packaging script and the release notes file
tools/iconpack/     renders the desktop app's icon set from Lucide SVG sources
tools/brand/        generates the product mark artwork
.github/workflows/  release.yml — builds, zips and publishes a pre-release on v* tags
docs/images/        README banner, icon and the GUI screenshots
docs/index.html     GitHub Pages landing page (served from /docs)
CONTRIBUTING.md     contribution terms (MIT, inbound = outbound)
LICENSE             MIT licence
THIRD-PARTY-NOTICES.md  notices for the bundled third-party components
```

Each of `Stub/`, `Packer/`, `OpenAppPackerCLI/` and `OpenAppPacker/` owns one boundary. The stub is everything that executes inside a packed program; no pack-time code (container writer, compressor, resource rewriter) is linked into it, and the gate checks for that. The packer library writes the bytes the stub reads.

### Releasing

Releases are cut by pushing a version tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

`.github/workflows/release.yml` builds the stub on both architectures and the three C# projects on a Windows runner, stages and zips them with `tools/release/make-release.ps1 -SkipBuild`, smoke-tests the packaged CLI (`--version`, a pack of an x64 and an x86 payload through the default stub lookup, then `info` on both) and publishes `OpenAppPacker-<version>-win.zip` with a `.sha256` sidecar as a **pre-release** with auto-generated notes. A manual dispatch accepts an optional `tag` input and an opt-in `run_gate` toggle that runs the full acceptance gate (~19 minutes) before publishing. `tools/release/README.md` documents the local equivalent (`make-release.ps1`: `-Version`, `-Tag`, `-Configuration`, `-OutputDir`, `-SkipBuild`, `-NoZip`).

## Testing

The acceptance gate has one entry point, `tools/gate/verify-all.sh`; `tools/gate/verify-all.ps1` is its PowerShell companion, which launches children, renders the report and does the pre-build process hygiene. It runs six stages — hygiene, build, test, parity, runtime and security — and writes its report to `tools/gate/reports/verify-latest.txt`. The report is generated, never committed, so a fresh clone has none until the gate runs.

```bash
git status --porcelain                     # confirm the tree is clean before recording a report
bash tools/gate/verify-all.sh              # writes tools/gate/reports/verify-latest.txt

# cold run: delete the stub build trees first
VERIFY_CLEAN=1 bash tools/gate/verify-all.sh
```

What the stages check:

- **Hygiene** — no OpenAppPacker, CLI, stub or test process left running before or after.
- **Build** — the stub on both architectures and the three C# projects, with warning counts split into unexpected / total / known-benign CS1668.
- **Test** — the stub's 26 suites on x64 and on x86, with an assertion that the two architectures report the same number of checks: container reader corruption, mapping of large packed images, virtual file system and write redirection, registry store and notification, virtual delete, identity and integrity under all launch modes, section substitution, manual mapping and TLS, pipes, CLR hosting, splash and PNG decoding, the inflated-entry cache, the debug log and command line, dialog filtering, the run-as-virtual-exe launcher, the shared environment and the live file arena, allocation-failure and concurrency edge cases, and module/PEB identity. The recorded run reported **2,683 checks per architecture from 26 suites, 0 failures**.
- **Parity** — one fixture project is packed through the CLI and through the GUI's headless `--pack-project` switch, and the two images must be byte-identical in the same build (724,700 bytes, 4 entries, flags `0x00000000` on the recorded run). The SHA-256 of a pack is per build — the linker stamps a timestamp — so it is reported for information, never used as a cross-build gate.
- **Runtime** — both packed images run, the payload reads its embedded virtual file, `info` round-trips entries, paths and sizes, and every started process exits.
- **Security** — 0 pack-time symbols in `cag_stub.lib` on both architectures, exactly the five expected imports in `cagent.exe` (`advapi32.dll,gdi32.dll,kernel32.dll,ntdll.dll,user32.dll`), and 0 trust-forgery API references in the stub sources.
- **Report** — all six stages present.

The recorded run closed with **84 gate-level checks: 84 pass, 0 fail, 0 skip**.

A single stub suite can be run directly from `Stub/build/bin/Release/` (or `build32/...` for x86); each executable finds its fixtures beside itself. `test_livefile` and `test_sharedenv` cover the live shared file layer, `test_bigimage` covers packed images over 256 MiB, `test_container_corrupt` covers the adversarial reader, `test_identity` and `test_integrity*` cover identity and verification across the launch modes.

The component test programs that live outside the CMake tree (`OpenAppPackerCLI/tests/*.cs.txt`, `Packer/Container/tests/*.cs.txt`, `Packer/Resources/Tests/*.cs.txt`) are C# sources stored with a `.txt` suffix; the run scripts beside them copy and compile each one as a small console test.

Do not lift a hash, a byte count or a check total out of a report into a document as an invariant. Quote them as "for this build" or "for this tree".

**Not verified** — interactive GUI behaviour beyond the headless pack path and the built binary; splash appearance on multi-monitor or high-DPI setups (geometry, styles and lifetimes are tested); packing a 32-bit payload through the GUI (the x86 stub suites run, but no GUI x86 pack is in the gate); the component-level test scripts outside the gate; a signed payload run end to end as the process image.

## Licence and Third-Party Notices

OpenAppPacker is released under the MIT License; see `LICENSE` ("Copyright (c) 2026 OpenAppPacker contributors"). Output produced by the packer — a packed executable and the container inside it — is the user's own work and carries no licence condition from this project; the MIT licence also places no restriction on the payload the packer embeds.

Third-party components keep their own licences and their notices are reproduced in `THIRD-PARTY-NOTICES.md`:

| Component | Licence | In a built binary? |
|---|---|---|
| MinHook and its HDE decoder | BSD-2-Clause | yes — linked into `cag_stub.lib` and `cagent.exe` |
| MemoryModule | MPL-2.0 (file-level copyleft; source in `Stub/third_party/memorymodule/`) | yes — linked into `cag_stub.lib` and `cagent.exe` |
| Lucide icon PNGs | ISC, MIT for the Feather-derived set | yes — embedded in `OpenAppPacker.exe` |
| Inter typeface | SIL OFL 1.1, `OFL-Inter.txt` | yes — embedded in `OpenAppPacker.exe` |
| MSVC C runtime | Microsoft toolset terms, statically linked | yes — inside `cagent.exe` and `cag_stub.lib` |
| pngjs, @resvg/resvg-js, CMake | MIT, MPL-2.0, BSD-3-Clause | no — build-time only |

The DEFLATE/zlib decoder in `Stub/src/inflate.c` and the PNG decoder in `Stub/src/png.c` were written for this project; the packer compresses with the .NET Framework's `DeflateStream`, and no zlib source is in the tree.

**Independence.** OpenAppPacker is an independent open-source project, not affiliated with or endorsed by any other application packer. Windows is a trademark of the Microsoft group of companies.

## Contributing

Contributions are accepted under the MIT licence in `LICENSE` (inbound = outbound). No copyright assignment and no contributor licence agreement is required; see `CONTRIBUTING.md`. Files under `Stub/third_party/` keep their own licences and are not relicensed by a contribution. Run `bash tools/gate/verify-all.sh` before opening a pull request.

## Licence

OpenAppPacker is released under the [MIT License](LICENSE).
