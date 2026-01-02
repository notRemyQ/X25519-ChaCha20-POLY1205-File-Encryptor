#pragma comment(linker, "/SUBSYSTEM:CONSOLE")
#pragma comment(linker, "/ENTRY:wmainCRTStartup")

#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>
#include "curve25519-donna.h"

#pragma comment(lib, "advapi32.lib")

const uint8_t basepoint[32] = { 9 };
const uint32_t CRYPTO_VERSION = 0x00020001; // v2.1

BYTE master_public[32];
BYTE master_private[32];

// We read the stubs into mem and use the find_needle function to find the placeholders
BYTE* find_needle(BYTE* haystack, size_t haystack_len, BYTE* needle, size_t needle_len) {
    if (needle_len == 0 || haystack_len < needle_len)
        return NULL;

    for (size_t i = 0; i <= haystack_len - needle_len; i++) {
        if (memcmp(haystack + i, needle, needle_len) == 0)
            return haystack + i;
    }
    return NULL;
}

BOOL writeKeys() {
    DWORD bytesWritten = 0;
    BOOL success = TRUE;

    HANDLE hKey = CreateFileA("master_public.key", GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hKey == INVALID_HANDLE_VALUE) {
        printf("Error: Failed to create master_public.key\n");
        return FALSE;
    }

    if (!WriteFile(hKey, master_public, 32, &bytesWritten, NULL) || bytesWritten != 32) {
        printf("Error: Failed to write master_public.key\n");
        success = FALSE;
    }
    CloseHandle(hKey);

    hKey = CreateFileA("master_private.key", GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hKey == INVALID_HANDLE_VALUE) {
        printf("Error: Failed to create master_private.key\n");
        return FALSE;
    }

    if (!WriteFile(hKey, master_private, 32, &bytesWritten, NULL) || bytesWritten != 32) {
        printf("Error: Failed to write master_private.key\n");
        success = FALSE;
    }
    CloseHandle(hKey);

    return success;
}

BOOL patchBinary(LPCSTR in, LPCSTR out, BYTE* key_to_patch, BOOL is_encryptor) {
    DWORD bytesRead = 0;
    DWORD bytesWritten = 0;
    DWORD fileSize = 0;

    HANDLE hStub = CreateFileA(in, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hStub == INVALID_HANDLE_VALUE) {
        printf("Error: Failed to open %s\n", in);
        return FALSE;
    }

    fileSize = GetFileSize(hStub, NULL);
    if (fileSize == INVALID_FILE_SIZE || fileSize == 0) {
        printf("Error: Invalid file size for %s\n", in);
        CloseHandle(hStub);
        return FALSE;
    }

    BYTE* mem = (BYTE*)malloc(fileSize);
    if (!mem) {
        printf("Error: Memory allocation failed\n");
        CloseHandle(hStub);
        return FALSE;
    }

    if (!ReadFile(hStub, mem, fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        printf("Error: Failed to read %s\n", in);
        free(mem);
        CloseHandle(hStub);
        return FALSE;
    }
    CloseHandle(hStub);

    // Placeholders - must match stub definitions exactly (32 bytes each)
    BYTE enc_marker[32] = {
        'c',  'u',  'r',  'v',  'p',  'a',  't',  't',  'e',  'r',
        'n',  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00
    };

    BYTE dec_marker[32] = {
        'd',  'e',  'c',  'r',  'y',  'p',  't',  'p',  'a',  't',
        't',  'e',  'r',  'n',  0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00
    };

    BYTE* marker = is_encryptor ? enc_marker : dec_marker;
    BYTE* offset = find_needle(mem, fileSize, marker, 32);

    if (!offset) {
        printf("Error: Placeholder not found in %s\n", in);
        free(mem);
        return FALSE;
    }

    printf("Found placeholder at offset: 0x%p\n", (void*)(offset - mem));

    // Copy the 32-byte key into the placeholder location
    memcpy(offset, key_to_patch, 32);

    HANDLE hOut = CreateFileA(out, GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hOut == INVALID_HANDLE_VALUE) {
        printf("Error: Failed to create %s\n", out);
        free(mem);
        return FALSE;
    }

    BOOL writeSuccess = WriteFile(hOut, mem, fileSize, &bytesWritten, NULL) &&
        (bytesWritten == fileSize);

    CloseHandle(hOut);
    free(mem);

    if (!writeSuccess) {
        printf("Error: Failed to write %s\n", out);
        DeleteFileA(out);
        return FALSE;
    }

    return TRUE;
}

BOOL generateMasterKeys() {
    HCRYPTPROV hProv;

    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES,
            CRYPT_VERIFYCONTEXT | CRYPT_NEWKEYSET)) {
            printf("Error: Failed to acquire cryptographic context\n");
            return FALSE;
        }
    }

    if (!CryptGenRandom(hProv, 32, master_private)) {
        printf("Error: Failed to generate random bytes\n");
        CryptReleaseContext(hProv, 0);
        return FALSE;
    }

    // curve25519 clamping
    master_private[0] &= 248;
    master_private[31] &= 127;
    master_private[31] |= 64;

    curve25519_donna(master_public, master_private, basepoint);

    CryptReleaseContext(hProv, 0);

    printf("  -> Curve25519 keypair generated\n");

    return TRUE;
}

BOOL ValidateBuildEnvironment() {
    WIN32_FIND_DATAA findData;
    HANDLE hFind;

    hFind = FindFirstFileA("stub\\enc.bin", &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        printf("Error: stub\\enc.bin not found\n");
        return FALSE;
    }
    FindClose(hFind);

    hFind = FindFirstFileA("stub\\dec.bin", &findData);
    if (hFind == INVALID_HANDLE_VALUE) {
        printf("Error: stub\\dec.bin not found\n");
        return FALSE;
    }
    FindClose(hFind);

    return TRUE;
}

int wmain(int argc, wchar_t* argv[]) {
    printf("======================================\n");
    printf("      Crypter Builder v2.1           \n");
    printf("======================================\n\n");

    if (!ValidateBuildEnvironment()) {
        printf("build environment validation failed\n");
        return 1;
    }

    printf("Generating master keypair...\n");
    if (!generateMasterKeys()) {
        printf("error: Key generation failed\n");
        return 1;
    }

    printf("Patching encryptor...\n");
    if (!patchBinary("stub\\enc.bin", "encryptor.exe", master_public, TRUE)) {
        printf("error: Failed to create encryptor.exe\n");
        return 1;
    }
    printf("  -> encryptor.exe created\n");

    printf("Patching decryptor...\n");
    if (!patchBinary("stub\\dec.bin", "decryptor.exe", master_private, FALSE)) {
        printf("error: Failed to create decryptor.exe\n");
        return 1;
    }
    printf("  -> decryptor.exe created\n");

    printf("Writing key files...\n");
    if (!writeKeys()) {
        printf("Warning: Failed to write key files\n");
        return 1;
    }
    printf("  -> master_public.key saved\n");
    printf("  -> master_private.key saved\n");

    printf("\n======================================\n");
    printf("       Build completed\n");
    printf("======================================\n\n");

    printf("Public Key:  ");
    for (size_t i = 0; i < 32; i++) {
        printf("%02X", master_public[i]);
    }
    printf("\n");

    printf("WARNING: Keep master_private.key and decryptor.exe secure!\n\n");

    system("pause");
    return 0;
}