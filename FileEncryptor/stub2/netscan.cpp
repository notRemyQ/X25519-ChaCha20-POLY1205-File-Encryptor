#include "netscan.h"

extern void ProcessDirectory(const wchar_t* path);

namespace NetScan {

    // Simplified just scan mounted network drives
    void ProcessConnectedNetworkDrives() {
        DWORD drivesMask = GetLogicalDrives();

        for (DWORD i = 0; i < 26; i++) {
            if (drivesMask & (1 << i)) {
                wchar_t drivePath[4] = { (wchar_t)(L'A' + i), L':', L'\\', L'\0' };

                UINT driveType = GetDriveTypeW(drivePath);
                
                // Only process network drives
                if (driveType == DRIVE_REMOTE) {
                    // Quick check if accessible
                    DWORD attrs = GetFileAttributesW(drivePath);
                    if (attrs != INVALID_FILE_ATTRIBUTES && 
                        (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                        
                        ProcessDirectory(drivePath);
                        Sleep(100);
                    }
                }
            }
        }
    }

} // namespace NetScan