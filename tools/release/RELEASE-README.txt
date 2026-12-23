OpenAppPacker {{VERSION}} — Windows Release
===========================================

OpenAppPacker packs a Windows application together with its files and its
registry into one executable.

Contents
--------

  OpenAppPacker.exe            GUI front end
  OpenAppPacker.exe.config     GUI runtime configuration, if present beside the exe
  OpenAppPackerCLI.exe         command-line front end
  OpenAppPackerCLI.exe.config  CLI runtime configuration, if present beside the exe
  OpenAppPacker.Packing.dll    packing library, required beside both front ends
  stub\cagent.exe              64-bit stub
  stub\clr_bootstrap.dll       64-bit CLR host bootstrap, embedded for managed payloads
  stub\x86\cagent.exe          32-bit stub
  stub\x86\clr_bootstrap.dll   32-bit CLR host bootstrap, embedded for managed payloads
  README.txt                   this file
  README.md                    project documentation
  LICENSE                      MIT License
  THIRD-PARTY-NOTICES.md       third-party notices
  OFL-Inter.txt                Inter typeface license (SIL OFL 1.1)

Quick Start
-----------

  OpenAppPackerCLI.exe pack <project.oaproj> -o <output.exe>
  OpenAppPackerCLI.exe pack --input <payload.exe> --output <output.exe>
  OpenAppPackerCLI.exe info <packed.exe>
  OpenAppPackerCLI.exe --help

Packing a 32-Bit Payload
------------------------

The stub is picked to match the payload. Both front ends use the stub named by
--stub, or cagent.exe in the folder named by the CAOP_CAGENT_DIR environment
variable when it is set; otherwise they pick the stub that matches the payload
beside the executable: a 32-bit payload uses stub\x86\cagent.exe, a 64-bit
payload uses stub\cagent.exe. For example:

  OpenAppPackerCLI.exe pack <project.oaproj> -o <output.exe> --stub stub\x86\cagent.exe

Managed Payloads
----------------

A managed (.NET) payload is hosted through a CLR host. The packer embeds
clr_bootstrap.dll automatically at Z:\clr_bootstrap.dll for a managed payload;
it is shipped beside each stub (stub\clr_bootstrap.dll for x64,
stub\x86\clr_bootstrap.dll for x86). Set CAOP_CLR_BOOTSTRAP to override the
path the packer reads. A package that already carries Z:\clr_bootstrap.dll or
C:\clr_bootstrap.dll keeps its own copy.

Requirements
------------

  Windows 10 or 11, x64. The front ends need .NET Framework 4.8. Packed
  executables use the stub's statically linked runtime and have no separate
  runtime dependency.

Licenses
--------

  OpenAppPacker is released under the MIT License; see LICENSE. Third-party
  components and their licenses are listed in THIRD-PARTY-NOTICES.md. The
  embedded Inter typeface is under the SIL Open Font License 1.1; see
  OFL-Inter.txt.
