// injector_pid.cpp
// Build:
//   cl /EHsc /W4 /D_CRT_SECURE_NO_WARNINGS injector_pid.cpp user32.lib advapi32.lib /Fe:injector_pid.exe
// FOR LAB DEBUGGING ONLY.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>
#include <cstdlib>

// ---------------------------------------------------------------------------
// Resolve a PID from an image name (case-insensitive). Returns 0 if not found.
// ---------------------------------------------------------------------------
static DWORD FindPidByName(const std::wstring& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name.c_str()) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

// ---------------------------------------------------------------------------
// Validate that a file exists and is a regular file
// ---------------------------------------------------------------------------
static bool FileExistsW(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// ---------------------------------------------------------------------------
// Enable SeDebugPrivilege (best-effort; required for protected targets)
// ---------------------------------------------------------------------------
static void EnableDebugPrivilege() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return;
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(tok);
}

// ---------------------------------------------------------------------------
// Is the target 32-bit? (bool return is fine — this is our helper)
// ---------------------------------------------------------------------------
static bool IsWow64(HANDLE hProc) {
    BOOL wow = FALSE;                          // must be BOOL, not bool
    if (!IsWow64Process(hProc, &wow)) return false;
    return wow != FALSE;
}

// ---------------------------------------------------------------------------
// InjectDllByPid
// ---------------------------------------------------------------------------
static bool InjectDllByPid(DWORD pid,
                           const std::wstring& dllPathW,
                           const std::wstring& procName) {
    std::wcout << L"[+] Target PID  : " << pid << L"\n";
    std::wcout << L"[+] Target Name : " << procName << L"\n";
    std::wcout << L"[+] Target DLL  : " << dllPathW << L"\n";

    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION  | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!hProc) {
        std::wcerr << L"[-] OpenProcess failed: " << GetLastError()
                   << L" (run as Administrator / enable SeDebugPrivilege)\n";
        return false;
    }

    if (pid == GetCurrentProcessId()) {
        std::wcerr << L"[-] Refusing to inject into injector_pid.exe itself\n";
        CloseHandle(hProc);
        return false;
    }

    bool targetWow = IsWow64(hProc);

#ifdef _WIN64
    // Detect whether *we* are running as WOW64 (we shouldn't be if we're 64-bit,
    // but check anyway to be safe).
    BOOL selfWow = FALSE;                      // <-- BOOL, not bool
    IsWow64Process(GetCurrentProcess(), &selfWow);
    (void)selfWow;                             // not used beyond the check

    if (targetWow) {
        std::wcerr << L"[-] 32-bit target detected from a 64-bit injector — "
                      L"build a 32-bit injector_pid.exe\n";
        CloseHandle(hProc);
        return false;
    }
#else
    if (!targetWow) {
        std::wcerr << L"[-] 64-bit target detected from a 32-bit injector — "
                      L"build a 64-bit injector_pid.exe\n";
        CloseHandle(hProc);
        return false;
    }
#endif

    const size_t bytes = (dllPathW.size() + 1) * sizeof(wchar_t);
    LPVOID pRemote = VirtualAllocEx(hProc, nullptr, bytes,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pRemote) {
        std::wcerr << L"[-] VirtualAllocEx failed: " << GetLastError() << L"\n";
        CloseHandle(hProc);
        return false;
    }

    if (!WriteProcessMemory(hProc, pRemote, dllPathW.c_str(), bytes, nullptr)) {
        std::wcerr << L"[-] WriteProcessMemory failed: " << GetLastError() << L"\n";
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    LPTHREAD_START_ROUTINE pLoadLibraryW =
        k32 ? (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryW")
            : nullptr;
    if (!pLoadLibraryW) {
        std::wcerr << L"[-] GetProcAddress(LoadLibraryW) failed: "
                   << GetLastError() << L"\n";
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    std::wcout << L"[*] Calling LoadLibraryW in target...\n";
    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
                                        pLoadLibraryW, pRemote, 0, nullptr);
    if (!hThread) {
        std::wcerr << L"[-] CreateRemoteThread failed: " << GetLastError() << L"\n";
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    DWORD wr = WaitForSingleObject(hThread, 15000);
    DWORD exitCode = 0;
    if (wr == WAIT_OBJECT_0) {
        GetExitCodeThread(hThread, &exitCode);
        if (exitCode == 0) {
            std::wcerr << L"[-] Remote LoadLibraryW returned NULL "
                          L"(DLL not found / DllMain returned FALSE / signature policy)\n";
            CloseHandle(hThread);
            VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
            CloseHandle(hProc);
            return false;
        }
        std::wcout << L"[+] Remote LoadLibraryW returned HMODULE 0x"
                   << std::hex << exitCode << std::dec << L"\n";
    } else if (wr == WAIT_TIMEOUT) {
        std::wcerr << L"[-] Remote thread timed out after 15s "
                      L"(loader lock held, or target is frozen)\n";
        TerminateThread(hThread, 0);
        CloseHandle(hThread);
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    } else {
        std::wcerr << L"[-] WaitForSingleObject failed: " << GetLastError() << L"\n";
        CloseHandle(hThread);
        VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    CloseHandle(hThread);
    VirtualFreeEx(hProc, pRemote, 0, MEM_RELEASE);
    CloseHandle(hProc);
    std::wcout << L"[+] Injection complete.\n";
    return true;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int wmain(int argc, wchar_t** argv) {
    std::wcout << L"=== injector_pid ===\n";

    if (argc < 3) {
        std::wcout << L"Usage:\n"
                   L"  injector_pid.exe <PID> <Absolute_Path_To_DLL>\n"
                   L"  injector_pid.exe --name <ImageName.exe> <Absolute_Path_To_DLL>\n"
                   L"Examples:\n"
                   L"  injector_pid.exe 4120 \"C:\\Lab\\sysblend.dll\"\n"
                   L"  injector_pid.exe --name notepad.exe \"C:\\Lab\\sysblend.dll\"\n";
        return 1;
    }

    DWORD pid = 0;
    std::wstring dllPath;

    if (_wcsicmp(argv[1], L"--name") == 0) {
        if (argc < 4) {
            std::wcerr << L"[-] --name requires: --name <ImageName.exe> <DLL>\n";
            return 1;
        }
        std::wstring name = argv[2];
        dllPath = argv[3];

        EnableDebugPrivilege();
        pid = FindPidByName(name);
        if (!pid) {
            std::wcerr << L"[-] No running process named '" << name << L"'\n";
            return 1;
        }
        std::wcout << L"[+] Resolved '" << name << L"' to PID " << pid << L"\n";
    } else {
        wchar_t* end = nullptr;
        unsigned long p = wcstoul(argv[1], &end, 10);
        if (end == argv[1] || *end != L'\0' || p == 0 || p > 0xFFFFFFFFul) {
            std::wcerr << L"[-] Invalid PID: " << argv[1] << L"\n";
            return 1;
        }
        pid = (DWORD)p;
        dllPath = argv[2];
    }

    if (!FileExistsW(dllPath)) {
        std::wcerr << L"[-] DLL not found: " << dllPath << L"\n";
        return 1;
    }

    if (dllPath.size() < 3 || dllPath[1] != L':' || dllPath[2] != L'\\') {
        WCHAR abs[MAX_PATH] = { 0 };
        if (GetFullPathNameW(dllPath.c_str(), MAX_PATH, abs, nullptr)) {
            dllPath = abs;
        }
    }

    EnableDebugPrivilege();

    std::wstring procName = L"<unknown>";
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{ sizeof(pe) };
            if (Process32FirstW(snap, &pe)) {
                do {
                    if (pe.th32ProcessID == pid) {
                        procName = pe.szExeFile;
                        break;
                    }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
    }

    bool ok = InjectDllByPid(pid, dllPath, procName);
    return ok ? 0 : 2;
}