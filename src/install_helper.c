#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>

static int SafeFormatW(wchar_t* dst, size_t cap, const wchar_t* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int n = _vsnwprintf_s(dst, cap, _TRUNCATE, fmt, args);
    va_end(args);
    return (n > 0 && (size_t)n < cap) ? 1 : 0;
}

static void LogMsg(const wchar_t* msg) {
    wchar_t tempPath[MAX_PATH];
    DWORD len = GetTempPathW(MAX_PATH, tempPath);
    if (len == 0 || len >= MAX_PATH) {
        return;
    }
    if (wcscat_s(tempPath, MAX_PATH, L"nvcpl_install.log") != 0) {
        return;
    }
    FILE* f = NULL;
    if (_wfopen_s(&f, tempPath, L"a, ccs=UTF-8") == 0 && f) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        fwprintf(f, L"[%04d-%02d-%02d %02d:%02d:%02d] %s\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, msg);
        fclose(f);
    }
}

static void TerminateRunningProcessByName(const wchar_t* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return;
    }
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                HANDLE hProc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                if (hProc) {
                    TerminateProcess(hProc, 0);
                    WaitForSingleObject(hProc, 3000);
                    CloseHandle(hProc);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

static void StopRunningNvcplProcesses(void) {
    TerminateRunningProcessByName(L"nvcplui.exe");
    TerminateRunningProcessByName(L"NvGpuUtilization.exe");
}

static HRESULT CreateCleanShortcut(
    const wchar_t* lnkPath,
    const wchar_t* targetPath,
    const wchar_t* args,
    const wchar_t* workDir,
    const wchar_t* iconPath,
    int iconIndex,
    const wchar_t* desc
) {
    HRESULT hrInit = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hrInit) && hrInit != RPC_E_CHANGED_MODE) {
        return hrInit;
    }

    IShellLinkW* psl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void**)&psl);
    if (SUCCEEDED(hr)) {
        hr = psl->lpVtbl->SetPath(psl, targetPath);
        if (SUCCEEDED(hr) && args && wcslen(args) > 0) {
            hr = psl->lpVtbl->SetArguments(psl, args);
        }
        if (SUCCEEDED(hr) && workDir && wcslen(workDir) > 0) {
            hr = psl->lpVtbl->SetWorkingDirectory(psl, workDir);
        }
        if (SUCCEEDED(hr) && desc && wcslen(desc) > 0) {
            hr = psl->lpVtbl->SetDescription(psl, desc);
        }
        if (SUCCEEDED(hr)) {
            const wchar_t* chosenIcon = (iconPath && wcslen(iconPath) > 0) ? iconPath : targetPath;
            hr = psl->lpVtbl->SetIconLocation(psl, chosenIcon, iconIndex);
        }

        if (SUCCEEDED(hr)) {
            IPersistFile* ppf = NULL;
            hr = psl->lpVtbl->QueryInterface(psl, &IID_IPersistFile, (void**)&ppf);
            if (SUCCEEDED(hr)) {
                DeleteFileW(lnkPath);
                hr = ppf->lpVtbl->Save(ppf, lnkPath, TRUE);
                ppf->lpVtbl->Release(ppf);
            }
        }
        psl->lpVtbl->Release(psl);
    }

    if (hrInit == S_OK || hrInit == S_FALSE) {
        CoUninitialize();
    }
    return hr;
}

static void DeleteExactShortcut(const wchar_t* dirPath, const wchar_t* fileName) {
    wchar_t lnk[MAX_PATH];
    if (SafeFormatW(lnk, MAX_PATH, L"%s\\%s", dirPath, fileName)) {
        if (DeleteFileW(lnk)) {
            SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSH, lnk, NULL);
        }
    }
}

static void CleanControlPanelFiles(const wchar_t* dirPath, const wchar_t* const* files, size_t count) {
    for (size_t i = 0; i < count; i++) {
        wchar_t filePath[MAX_PATH];
        if (SafeFormatW(filePath, MAX_PATH, L"%s%s", dirPath, files[i])) {
            DeleteFileW(filePath);
        }
    }
}

static int HasUninstallFlag(void) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) {
        return 0;
    }
    int isUninstall = 0;
    for (int i = 1; i < argc; i++) {
        if (_wcsicmp(argv[i], L"/uninstall") == 0 ||
            _wcsicmp(argv[i], L"-uninstall") == 0 ||
            _wcsicmp(argv[i], L"/u") == 0 ||
            _wcsicmp(argv[i], L"-u") == 0) {
            isUninstall = 1;
            break;
        }
    }
    LocalFree(argv);
    return isUninstall;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, PWSTR pCmdLine, int nCmdShow) {
    (void)hInstance;
    (void)hPrevInstance;
    (void)pCmdLine;
    (void)nCmdShow;

    wchar_t dstDir[MAX_PATH];
    DWORD len = GetEnvironmentVariableW(L"ProgramW6432", dstDir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        if (FAILED(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, 0, dstDir))) {
            LogMsg(L"install_helper: FAILED to resolve Program Files path.");
            return 1;
        }
    }
    if (wcscat_s(dstDir, MAX_PATH, L"\\NVIDIA Corporation\\Control Panel Client\\") != 0) {
        LogMsg(L"install_helper: Destination path overflow.");
        return 1;
    }

    static const wchar_t* const kCplFiles[] = {
        L"nvcplui.exe",
        L"nvcpluir.dll",
        L"NvGpuUtilization.exe",
        L"nvImage.dll",
        L"EULA.txt"
    };
    const size_t kNumFiles = sizeof(kCplFiles) / sizeof(kCplFiles[0]);

    static const wchar_t* const kKnownShortcutNames[] = {
        L"NVIDIA Control Panel.lnk",
        L"Панель управления NVIDIA.lnk"
    };
    const size_t kNumShortcuts = sizeof(kKnownShortcutNames) / sizeof(kKnownShortcutNames[0]);

    wchar_t logBuf[1024];

    // =========================================================================
    // UNINSTALL MODE
    // =========================================================================
    if (HasUninstallFlag()) {
        LogMsg(L"install_helper: UNINSTALL mode started.");
        StopRunningNvcplProcesses();

        const int csidlsDesktop[] = { CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_DESKTOPDIRECTORY };
        for (int i = 0; i < 2; i++) {
            wchar_t deskPath[MAX_PATH];
            if (SUCCEEDED(SHGetFolderPathW(NULL, csidlsDesktop[i], NULL, 0, deskPath))) {
                for (size_t s = 0; s < kNumShortcuts; s++) {
                    DeleteExactShortcut(deskPath, kKnownShortcutNames[s]);
                }
            }
        }

        const int csidlsPrograms[] = { CSIDL_COMMON_PROGRAMS, CSIDL_PROGRAMS };
        for (int i = 0; i < 2; i++) {
            wchar_t startPath[MAX_PATH];
            if (SUCCEEDED(SHGetFolderPathW(NULL, csidlsPrograms[i], NULL, 0, startPath))) {
                wchar_t nvdDir[MAX_PATH];
                if (SafeFormatW(nvdDir, MAX_PATH, L"%s\\NVIDIA Corporation", startPath)) {
                    for (size_t s = 0; s < kNumShortcuts; s++) {
                        DeleteExactShortcut(nvdDir, kKnownShortcutNames[s]);
                    }
                    RemoveDirectoryW(nvdDir);
                }
            }
        }

        CleanControlPanelFiles(dstDir, kCplFiles, kNumFiles);
        RemoveDirectoryW(dstDir);

        wchar_t parentDir[MAX_PATH];
        if (wcscpy_s(parentDir, MAX_PATH, dstDir) == 0) {
            wchar_t* lastSlash = wcsrchr(parentDir, L'\\');
            if (lastSlash && lastSlash > parentDir) {
                *lastSlash = L'\0';
                lastSlash = wcsrchr(parentDir, L'\\');
                if (lastSlash) {
                    *(lastSlash + 1) = L'\0';
                    RemoveDirectoryW(parentDir);
                }
            }
        }

        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, NULL, NULL);
        LogMsg(L"install_helper: UNINSTALL complete.");
        return 0;
    }

    // =========================================================================
    // INSTALL MODE
    // =========================================================================
    LogMsg(L"install_helper: INSTALL mode started.");
    StopRunningNvcplProcesses();

    wchar_t srcDir[MAX_PATH];
    DWORD modLen = GetModuleFileNameW(NULL, srcDir, MAX_PATH);
    if (modLen == 0 || modLen >= MAX_PATH) {
        LogMsg(L"install_helper: FAILED GetModuleFileNameW.");
        return 1;
    }
    wchar_t* lastSlash = wcsrchr(srcDir, L'\\');
    if (lastSlash) {
        *(lastSlash + 1) = L'\0';
    }

    if (SafeFormatW(logBuf, 1024, L"Source: %s, Destination: %s", srcDir, dstDir)) {
        LogMsg(logBuf);
    }

    wchar_t partDir[MAX_PATH];
    if (wcscpy_s(partDir, MAX_PATH, dstDir) != 0) {
        return 1;
    }
    for (wchar_t* p = partDir; *p; p++) {
        if (*p == L'\\') {
            *p = L'\0';
            if (wcslen(partDir) > 2) {
                CreateDirectoryW(partDir, NULL);
            }
            *p = L'\\';
        }
    }
    if (!CreateDirectoryW(dstDir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        LogMsg(L"install_helper: FAILED to create destination directory.");
        return 1;
    }

    size_t copied = 0;
    size_t failed = 0;
    for (size_t i = 0; i < kNumFiles; i++) {
        wchar_t srcFile[MAX_PATH];
        wchar_t dstFile[MAX_PATH];
        if (!SafeFormatW(srcFile, MAX_PATH, L"%s%s", srcDir, kCplFiles[i]) ||
            !SafeFormatW(dstFile, MAX_PATH, L"%s%s", dstDir, kCplFiles[i])) {
            LogMsg(L"FAILED path formatting during copy (exceeds MAX_PATH).");
            failed++;
            continue;
        }

        if (CopyFileW(srcFile, dstFile, FALSE)) {
            if (SafeFormatW(logBuf, 1024, L"Copied: %s -> %s", kCplFiles[i], dstFile)) {
                LogMsg(logBuf);
            }
            copied++;
        } else {
            DWORD err = GetLastError();
            if (SafeFormatW(logBuf, 1024, L"FAILED copy %s (error %lu)", kCplFiles[i], err)) {
                LogMsg(logBuf);
            }
            failed++;
        }
    }

    if (failed > 0 || copied != kNumFiles) {
        if (SafeFormatW(logBuf, 1024, L"install_helper ABORTED: copied=%zu, failed=%zu.", copied, failed)) {
            LogMsg(logBuf);
        }
        return 1;
    }

    wchar_t exePath[MAX_PATH];
    if (!SafeFormatW(exePath, MAX_PATH, L"%snvcplui.exe", dstDir)) {
        LogMsg(L"install_helper: FAILED exePath formatting.");
        return 1;
    }

    wchar_t desktopPath[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_DESKTOPDIRECTORY, NULL, 0, desktopPath))) {
        wchar_t lnkDesktop[MAX_PATH];
        if (SafeFormatW(lnkDesktop, MAX_PATH, L"%s\\NVIDIA Control Panel.lnk", desktopPath)) {
            HRESULT hr = CreateCleanShortcut(lnkDesktop, exePath, L"", dstDir, exePath, 0, L"NVIDIA Control Panel");
            if (SafeFormatW(logBuf, 1024, L"Created Desktop shortcut: %s (hr=0x%08lX)", lnkDesktop, hr)) {
                LogMsg(logBuf);
            }
            SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSH, lnkDesktop, NULL);
        }
    }

    wchar_t startPath[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_PROGRAMS, NULL, 0, startPath))) {
        wchar_t nvdStartDir[MAX_PATH];
        if (SafeFormatW(nvdStartDir, MAX_PATH, L"%s\\NVIDIA Corporation", startPath)) {
            CreateDirectoryW(nvdStartDir, NULL);
            wchar_t lnkStart[MAX_PATH];
            if (SafeFormatW(lnkStart, MAX_PATH, L"%s\\NVIDIA Control Panel.lnk", nvdStartDir)) {
                HRESULT hr = CreateCleanShortcut(lnkStart, exePath, L"", dstDir, exePath, 0, L"NVIDIA Control Panel");
                if (SafeFormatW(logBuf, 1024, L"Created Start shortcut: %s (hr=0x%08lX)", lnkStart, hr)) {
                    LogMsg(logBuf);
                }
                SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSH, lnkStart, NULL);
            }
        }
    }

    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_FLUSH, NULL, NULL);
    if (SafeFormatW(logBuf, 1024, L"install_helper finished. Copied %zu files.", copied)) {
        LogMsg(logBuf);
    }
    return 0;
}
