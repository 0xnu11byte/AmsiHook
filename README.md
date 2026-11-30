# AMSI Hook Toolkit

> **⚠️ Authorized Security Research Only**
> For authorized penetration testing, red team operations, and security research in environments you own or have written permission to test. Unauthorized use is illegal.

A minimal AMSI bypass PoC built on **Microsoft Detours**. Hooks `AmsiScanBuffer` and `AmsiScanString` inside a target process and substitutes scanned content with a clean string, neutralizing AMSI inspection for that process.

Includes a small PID/name-based DLL injector (`injector_pid.exe`) and instructions for Detours' `withdll.exe`.

---

## Table of Contents

- [What's in the box](#whats-in-the-box)
- [How it works](#how-it-works)
- [Prerequisites](#prerequisites)
- [Building](#building)
- [Usage](#usage)
- [Verifying the hook](#verifying-the-hook)
- [Troubleshooting](#troubleshooting)
- [Legal](#legal)

---

## What's in the box

| File | Purpose |
|------|---------|
| `amsi_hook.cpp` | Hook DLL. Exports ordinal #1. Hooks `AmsiScanBuffer` + `AmsiScanString`. |
| `injector_pid.cpp` | `CreateRemoteThread` + `LoadLibraryW` injector (PID or image name). |
| `README.md` | This file. |

Outputs: `amsi_hook.dll`, `injector_pid.exe`.

---

## How it works

1. `amsi_hook.dll` is loaded into the target (via `withdll.exe` or `injector_pid.exe`).
2. `DllMain` spawns a worker thread so hooks install **outside** the loader lock.
3. Worker calls `DetourAttach` on `AmsiScanBuffer` and `AmsiScanString`.
4. Intercepted scans forward a 4-byte `"Safe"` buffer (with **matching** length) to the real `AmsiScanBuffer`, returning `AMSI_RESULT_CLEAN`.
5. On explicit unload (`lpReserved == nullptr`), hooks are removed cleanly. On process exit, they are left in place.

PowerShell/.NET call `AmsiScanBuffer` directly; `cscript`/`wscript` route through `AmsiScanString` — hooking both covers legacy hosts.

**Not covered:** AppLocker, WDAC, CLM, Script Block Logging, or third-party `IAntimalwareProvider` scans that fire before `AmsiScanBuffer` returns.

---

## Prerequisites

| Requirement | Notes |
|-------------|-------|
| Windows 10/11 (x64 recommended) | Build for matching architecture |
| Visual Studio 2019/2022 (MSVC) with "Desktop development with C++" | Any recent MSVC toolset |
| **Detours 4.0.1+** | https://github.com/microsoft/Detours |
| Administrator / `SeDebugPrivilege` | Required by the injector |
| Architecture match | 64-bit injector → 64-bit target → 64-bit DLL |

Run commands from a **Developer Command Prompt** for the target architecture (`x64 Native Tools Command Prompt` for 64-bit).

---

set DETOURS=C:\Users\gaurav\Downloads\Detours-4.0.1\Detours-4.0.1
cd /d "%DETOURS%"
nmake
