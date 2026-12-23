# Release Packaging

`make-release.ps1` builds OpenAppPacker (or reuses existing build outputs) and
produces `dist/OpenAppPacker-<version>-win.zip`, the asset the GitHub release
workflow publishes.

## Local Use

```powershell
# Full build of both stubs + Packer/CLI/GUI, then stage + zip:
pwsh tools/release/make-release.ps1 -Version 0.1.0

# Reuse outputs already in the build trees:
pwsh tools/release/make-release.ps1 -Version 0.1.0 -SkipBuild

# Take the version from a tag or from the exact git tag at HEAD:
pwsh tools/release/make-release.ps1 -Tag v0.1.0
pwsh tools/release/make-release.ps1
```

Options: `-Version`, `-Tag`, `-Configuration Release|Debug`, `-OutputDir`
(default `<repo>/dist`), `-SkipBuild`, `-NoZip`.

`-Version` / `-Tag` accept a leading `v`; a numeric version with one to three
components and an optional `-prerelease` suffix (`0.1`, `0.1.0`,
`0.1.0-rc.1`) is normalized to `X.Y.Z[-suffix]`. Without either option the
script uses the exact tag at `HEAD`, else `0.0.0-dev.<short-sha>`. The version
is stamped into the assemblies with `dotnet build -p:Version=<version>`; the
projects carry only `<Version>0.1.0</Version>` and no pinned
`AssemblyVersion`/`FileVersion`, so the assembly version follows the stamp
(a `v0.2.0-rc.1` build reports `0.2.0.0`). The release workflow's smoke test
checks that `OpenAppPackerCLI --version` reports the tag's numeric version.

## Zip Layout

```
OpenAppPacker.exe              GUI (from OpenAppPacker/src/OpenAppPacker)
OpenAppPacker.exe.config       if generated
OpenAppPackerCLI.exe           CLI (from OpenAppPackerCLI)
OpenAppPackerCLI.exe.config    if generated
OpenAppPacker.Packing.dll      packing library (from Packer)
stub/cagent.exe                64-bit stub (Stub/build/bin/Release)
stub/clr_bootstrap.dll         64-bit CLR host bootstrap (Stub/build/bin/Release)
stub/x86/cagent.exe            32-bit stub (Stub/build32/bin/Release)
stub/x86/clr_bootstrap.dll     32-bit CLR host bootstrap (Stub/build32/bin/Release)
README.txt                     release readme (from RELEASE-README.txt)
README.md                      project documentation
LICENSE                        MIT License
THIRD-PARTY-NOTICES.md         third-party notices
OFL-Inter.txt                  Inter typeface license (from Assets/fonts)
```

Entries sit at the zip root with forward-slash names. PDBs are not shipped.
The script checks the PE machine of both stubs (x64 = `0x8664`,
x86 = `0x014c`) and reads the finished zip back to verify the required
entries, then writes `OpenAppPacker-<version>-win.zip.sha256` beside the zip.

## Stub Lookup in the Shipped Layout

Both front ends try `--stub` / `CAOP_CAGENT_DIR` first, then the stub that
matches the payload beside the executable: a 32-bit payload uses
`stub/x86/cagent.exe`, a 64-bit payload uses `stub/cagent.exe`. A stub can
still be named explicitly:

```
OpenAppPackerCLI.exe pack <project.oaproj> -o <out.exe> --stub stub\x86\cagent.exe
```

This is stated in the shipped `README.txt`.

## GitHub Actions

`.github/workflows/release.yml` runs on `windows-latest`:

- triggered by pushing any `v*` tag, or by `workflow_dispatch` with a `tag`
  input (created at the dispatched commit when it does not exist; when it
  exists it must point at the dispatched commit);
- pins the .NET SDK through `actions/setup-dotnet` (`10.0.x`, LTS at the time
  of writing; the projects target `net48` and the SDK restores the reference
  assemblies package when the runner has no targeting pack);
- builds the stub x64 + x86 via `Stub/build.ps1`, then Packer, CLI and GUI via
  `dotnet build -c Release -p:Version=<version>`;
- calls `make-release.ps1 -SkipBuild` to stage and zip;
- smoke-tests the staged `OpenAppPackerCLI.exe`: checks that `--version`
  reports the tag version, packs an x64 payload and an x86 payload through the
  default lookup (which picks `stub/cagent.exe` and `stub/x86/cagent.exe`
  respectively), then runs `info` on both results, and packs a managed x64 and
  x86 payload and runs them to confirm the auto-embedded `clr_bootstrap.dll`
  works from the staged layout;
- creates the release with `gh release create <tag> <zip> <sha256>
  --prerelease --generate-notes --title "OpenAppPacker <version>"` using the
  workflow token (`permissions: contents: write`).

The full acceptance gate (`tools/gate/verify-all.sh`) takes
around 19 minutes and is opt-in: set `run_gate: true` on a manual dispatch to
run it before packaging, which blocks publishing on failure. Normal tag
releases skip it to keep the release fast.

`dist/` at the repo root is generated output and is ignored by the root
`.gitignore`.
