#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <msiquery.h>
#include <tlhelp32.h>
#include <strsafe.h>
#include <stdlib.h>

// Windows Installer loads the x86 DLL directly in its impersonated action host.
#pragma comment(linker, "/export:CloseRunningClient=_CloseRunningClient@4")

static int Message(MSIHANDLE install, UINT flags, LPCWSTR text)
{
    MSIHANDLE record = MsiCreateRecord(0);
    if (!record) return -1;
    MsiRecordSetStringW(record, 0, text);
    int reply = MsiProcessMessage(install, (INSTALLMESSAGE)flags, record);
    MsiCloseHandle(record);
    return reply;
}

static BOOL IsTargetProcess(DWORD pid, LPCWSTR exe)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return FALSE;
    WCHAR path[32768];
    DWORD length = ARRAYSIZE(path);
    BOOL match = QueryFullProcessImageNameW(process, 0, path, &length) &&
        CompareStringOrdinal(path, -1, exe, -1, TRUE) == CSTR_EQUAL;
    CloseHandle(process);
    return match;
}

static DWORD FindRunningClient(LPCWSTR exe, DWORD *processId)
{
    *processId = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return GetLastError();
    PROCESSENTRY32W entry = { sizeof(entry) };
    BOOL next = Process32FirstW(snapshot, &entry);
    while (next) {
        if (CompareStringOrdinal(entry.szExeFile, -1, L"FSRDP.exe", -1, TRUE) == CSTR_EQUAL &&
            IsTargetProcess(entry.th32ProcessID, exe)) {
            *processId = entry.th32ProcessID;
            break;
        }
        next = Process32NextW(snapshot, &entry);
    }
    DWORD error = next ? ERROR_SUCCESS : GetLastError();
    CloseHandle(snapshot);
    return error == ERROR_NO_MORE_FILES ? ERROR_SUCCESS : error;
}

static void RequestExit(MSIHANDLE install, LPCWSTR exe)
{
    // The action host may be in session 0. Use the installer client's session.
    WCHAR property[24] = {0};
    DWORD length = ARRAYSIZE(property), sessionId;
    DWORD pid = GetCurrentProcessId();
    if (MsiGetPropertyW(install, L"CLIENTPROCESSID", property, &length) == ERROR_SUCCESS && length)
        pid = wcstoul(property, NULL, 10);
    if (!ProcessIdToSessionId(pid, &sessionId)) return;
    WCHAR name[100];
    if (FAILED(StringCchPrintfW(name, ARRAYSIZE(name), L"\\\\.\\pipe\\FSRDP_RDP_Closed_%lu", sessionId))) return;
    if (!WaitNamedPipeW(name, 1200)) return;
    HANDLE pipe = CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (pipe == INVALID_HANDLE_VALUE) return;
    ULONG serverPid;
    if (GetNamedPipeServerProcessId(pipe, &serverPid) && IsTargetProcess(serverPid, exe)) {
        static const char command[] = "[\"--prepare-uninstall\"]";
        DWORD written;
        WriteFile(pipe, command, sizeof(command) - 1, &written, NULL);
    }
    CloseHandle(pipe);
}

static BOOL ConfirmClose(MSIHANDLE install, DWORD processId, BOOL retry)
{
    WCHAR display[12];
    DWORD length = ARRAYSIZE(display);
    if (MsiGetPropertyW(install, L"FSRDPSETUPUI", display, &length) != ERROR_SUCCESS) return FALSE;
    if (length) {
        // Only the interactive bundle can give consent. WiX would otherwise
        // answer a files-in-use notification automatically in quiet mode.
        if (lstrcmpW(display, L"4") != 0) return FALSE;
        MSIHANDLE record = MsiCreateRecord(2);
        if (!record) return FALSE;
        int reply = 0;
        if (MsiRecordSetInteger(record, 1, (int)processId) == ERROR_SUCCESS &&
            MsiRecordSetStringW(record, 2, retry
                ? L"FSRDP всё ещё открыт. Сохраните изменения и закройте клиент через трей."
                : L"FSRDP — при закрытии завершатся активные подключения.") == ERROR_SUCCESS)
            reply = MsiProcessMessage(install, INSTALLMESSAGE_FILESINUSE, record);
        MsiCloseHandle(record);
        WCHAR result[96];
        if (SUCCEEDED(StringCchPrintfW(result, ARRAYSIZE(result), L"FSRDP close confirmation returned %d.", reply)))
            Message(install, INSTALLMESSAGE_INFO, result);
        return reply == IDOK;
    }
    // When the MSI is used directly it has no bootstrapper theme.
    if (retry)
        return Message(install, INSTALLMESSAGE_WARNING | MB_RETRYCANCEL | MB_ICONWARNING | MB_DEFBUTTON2,
            L"FSRDP всё ещё открыт. Сохраните изменения и закройте оставшиеся окна FSRDP "
            L"или выберите «Закрыть FSRDP» в трее. Нажмите «Повторить» для проверки.") == IDRETRY;
    return Message(install, INSTALLMESSAGE_WARNING | MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        L"FSRDP запущен. Закрыть клиент и продолжить? Активные подключения будут завершены. "
        L"Если клиент предложит сохранить изменения профиля, ответьте в его окне.") == IDYES;
}

UINT __stdcall CloseRunningClient(MSIHANDLE install)
{
    WCHAR exe[32768];
    DWORD length = ARRAYSIZE(exe);
    if (MsiGetTargetPathW(install, L"INSTALLFOLDER", exe, &length) != ERROR_SUCCESS ||
        FAILED(StringCchCatW(exe, ARRAYSIZE(exe), L"FSRDP.exe"))) return ERROR_INSTALL_FAILURE;
    DWORD processId;
    if (FindRunningClient(exe, &processId) != ERROR_SUCCESS) return ERROR_INSTALL_FAILURE;
    if (!processId) return ERROR_SUCCESS;
    BOOL retry = FALSE;
    while (ConfirmClose(install, processId, retry)) {
        RequestExit(install, exe);
        ULONGLONG start = GetTickCount64();
        do {
            if (FindRunningClient(exe, &processId) != ERROR_SUCCESS) return ERROR_INSTALL_FAILURE;
            if (!processId) return ERROR_SUCCESS;
            Sleep(250);
        } while (GetTickCount64() - start < 15000);
        retry = TRUE;
    }
    return ERROR_INSTALL_USEREXIT;
}
