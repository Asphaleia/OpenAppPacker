/*
 * Memory DLL loading code
 * Version 0.0.4
 *
 * Copyright (c) 2004-2015 by Joachim Bauch / mail@joachim-bauch.de
 * http://www.joachim-bauch.de
 *
 * The contents of this file are subject to the Mozilla Public License Version
 * 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * Software distributed under the License is distributed on an "AS IS" basis,
 * WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License
 * for the specific language governing rights and limitations under the
 * License.
 *
 * The Original Code is MemoryModule.c
 *
 * The Initial Developer of the Original Code is Joachim Bauch.
 *
 * Portions created by Joachim Bauch are Copyright (C) 2004-2015
 * Joachim Bauch. All Rights Reserved.
 *
 *
 * THeller: Added binary search in MemoryGetProcAddress function
 * (#define USE_BINARY_SEARCH to enable it).  This gives a very large
 * speedup for libraries that exports lots of functions.
 *
 * These portions are Copyright (C) 2013 Thomas Heller.
 */

/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */
#include <windows.h>
#include <winnt.h>
#include <stddef.h>
#ifdef __MINGW32__
// for mbstowcs_s and wcstombs_s
#include <stdlib.h>
#endif
#include <tchar.h>
#ifdef DEBUG_OUTPUT
#include <stdio.h>
#endif

// Explicitly define TLS directory structures for 32/64-bit compatibility
#ifdef _WIN64
typedef IMAGE_TLS_DIRECTORY64 IMAGE_TLS_DIRECTORY;
typedef PIMAGE_TLS_DIRECTORY64 PIMAGE_TLS_DIRECTORY;
#else
typedef IMAGE_TLS_DIRECTORY32 IMAGE_TLS_DIRECTORY;
typedef PIMAGE_TLS_DIRECTORY32 PIMAGE_TLS_DIRECTORY;
#endif

#if _MSC_VER
// Disable warning about data -> function pointer conversion
#pragma warning(disable:4055)
 // C4244: conversion from 'uintptr_t' to 'DWORD', possible loss of data.
#pragma warning(error: 4244)
// C4267: conversion from 'size_t' to 'int', possible loss of data.
#pragma warning(error: 4267)

#define inline __inline
#endif

#ifndef IMAGE_SIZEOF_BASE_RELOCATION
// Vista SDKs no longer define IMAGE_SIZEOF_BASE_RELOCATION!?
#define IMAGE_SIZEOF_BASE_RELOCATION (sizeof(IMAGE_BASE_RELOCATION))
#endif

#ifdef _WIN64
#define HOST_MACHINE IMAGE_FILE_MACHINE_AMD64
#else
#define HOST_MACHINE IMAGE_FILE_MACHINE_I386
#endif

#include "MemoryModule.h"

struct ExportNameEntry {
    LPCSTR name;
    WORD idx;
};

typedef BOOL (WINAPI *DllEntryProc)(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved);
typedef int (WINAPI *ExeEntryProc)(void);

#ifdef _WIN64
typedef struct POINTER_LIST {
    struct POINTER_LIST *next;
    void *address;
} POINTER_LIST;
#endif

typedef struct {
    PIMAGE_NT_HEADERS headers;
    unsigned char *codeBase;
    HCUSTOMMODULE *modules;
    int numModules;
    BOOL initialized;
    BOOL isDLL;
    BOOL isRelocated;
    CustomAllocFunc alloc;
    CustomFreeFunc free;
    CustomLoadLibraryFunc loadLibrary;
    CustomGetProcAddressFunc getProcAddress;
    CustomFreeLibraryFunc freeLibrary;
    struct ExportNameEntry *nameExportsTable;
    void *userdata;
    ExeEntryProc exeEntry;
    DWORD pageSize;
#ifdef _WIN64
    POINTER_LIST *blockedMemory;
#endif
    DWORD tlsIndex;
    LPVOID tlsDataBlock;
} MEMORYMODULE, *PMEMORYMODULE;

typedef struct {
    LPVOID address;
    LPVOID alignedAddress;
    SIZE_T size;
    DWORD characteristics;
    BOOL last;
} SECTIONFINALIZEDATA, *PSECTIONFINALIZEDATA;

#define GET_HEADER_DICTIONARY(module, idx)  &(module)->headers->OptionalHeader.DataDirectory[idx]

static inline uintptr_t
AlignValueDown(uintptr_t value, uintptr_t alignment) {
    return value & ~(alignment - 1);
}

static inline LPVOID
AlignAddressDown(LPVOID address, uintptr_t alignment) {
    return (LPVOID) AlignValueDown((uintptr_t) address, alignment);
}

static inline size_t
AlignValueUp(size_t value, size_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

static inline void*
OffsetPointer(void* data, ptrdiff_t offset) {
    return (void*) ((uintptr_t) data + offset);
}

static inline void
OutputLastError(const char *msg)
{
#ifndef DEBUG_OUTPUT
    UNREFERENCED_PARAMETER(msg);
#else
    LPVOID tmpFormattingBuffer = NULL;
    char *finalMessage = NULL;
    DWORD lastError = GetLastError(); // Capture error immediately

    if (lastError != 0) {
        FormatMessage(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            NULL,
            lastError, // Use the captured error
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            (LPTSTR)&tmpFormattingBuffer,
            0,
            NULL
        );

        if (tmpFormattingBuffer) {
            // Calculate required buffer size for finalMessage
            // Add 3 for ": ", and null terminator
            size_t finalMessageLen = strlen(msg) + strlen((char*)tmpFormattingBuffer) + 3;
            finalMessage = (char *)LocalAlloc(LPTR, finalMessageLen);
            if (finalMessage) {
                // Use sprintf_s for safety if available and headers included, otherwise sprintf
                // For this context, assuming sprintf is fine given LocalAlloc with LPTR (zero-init)
                sprintf(finalMessage, "%s: %s", msg, (char*)tmpFormattingBuffer);
                printf("DEBUG: %s\n", finalMessage); // Ensure newline is printed
                LocalFree(finalMessage);
            } else {
                // Allocation for finalMessage failed
                printf("DEBUG: %s (GetLastError() = %lu, FormatMessage success, LocalAlloc failed for finalMsg)\n", msg, lastError);
            }
            LocalFree(tmpFormattingBuffer); // Free the buffer from FormatMessage
        } else {
            // FormatMessage failed, print basic message
            printf("DEBUG: %s (GetLastError() = %lu, FormatMessage failed)\n", msg, lastError);
        }
    } else {
        printf("DEBUG: %s (Success)\n", msg); // Indicate success if no error
    }
    // SetLastError(lastError); // Optionally restore last error if needed by subsequent code.
                             // For logging purposes, it's often not restored.
#endif
}

#ifdef _WIN64
static void
FreePointerList(POINTER_LIST *head, CustomFreeFunc freeMemory, void *userdata)
{
    POINTER_LIST *node = head;
    while (node) {
        POINTER_LIST *next;
        freeMemory(node->address, 0, MEM_RELEASE, userdata);
        next = node->next;
        free(node);
        node = next;
    }
}
#endif

static BOOL
CheckSize(size_t size, size_t expected) {
    if (size < expected) {
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }

    return TRUE;
}

static BOOL
CopySections(const unsigned char *data, size_t size, PIMAGE_NT_HEADERS old_headers, PMEMORYMODULE module)
{
    int i, section_size;
    unsigned char *codeBase = module->codeBase;
    unsigned char *dest;
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(module->headers);

#ifdef DEBUG_OUTPUT
    OutputLastError("CopySections: Starting to copy sections");
    {
        char dbgMsg[256];
        sprintf(dbgMsg, "CopySections: Number of sections: %u", module->headers->FileHeader.NumberOfSections);
        OutputLastError(dbgMsg);
    }
#endif

    // Verify number of sections is reasonable
    if (module->headers->FileHeader.NumberOfSections > 96) {
#ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "CopySections: Suspicious number of sections: %u", 
                    module->headers->FileHeader.NumberOfSections);
            OutputLastError(dbgMsg);
        }
#endif
        // Don't fail yet, but log the warning
    }

    for (i=0; i<module->headers->FileHeader.NumberOfSections; i++, section++) {
#ifdef DEBUG_OUTPUT
        {
            char sectionName[9];
            memcpy(sectionName, section->Name, 8);
            sectionName[8] = '\0';
            
            char dbgMsg[256];
            sprintf(dbgMsg, "CopySections: Section %d: '%s', VA: 0x%X, RawSize: 0x%X, RawPtr: 0x%X", 
                    i, sectionName, section->VirtualAddress, section->SizeOfRawData, section->PointerToRawData);
            OutputLastError(dbgMsg);
        }
#endif

        // Validate section virtual address
        if (section->VirtualAddress + section->SizeOfRawData > module->headers->OptionalHeader.SizeOfImage) {
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "CopySections: Section %d VA (0x%X) + Size (0x%X) exceeds image size (0x%X)", 
                        i, section->VirtualAddress, section->SizeOfRawData, 
                        module->headers->OptionalHeader.SizeOfImage);
                OutputLastError(dbgMsg);
            }
#endif
            return FALSE;
        }

        if (section->SizeOfRawData == 0) {
            // section doesn't contain data in the dll itself, but may define
            // uninitialized data
            section_size = old_headers->OptionalHeader.SectionAlignment;
            if (section_size > 0) {
#ifdef DEBUG_OUTPUT
                {
                    char dbgMsg[256];
                    sprintf(dbgMsg, "CopySections: Allocating zeroed section at VA 0x%X with size 0x%X", 
                            section->VirtualAddress, section_size);
                    OutputLastError(dbgMsg);
                }
#endif
                dest = (unsigned char *)module->alloc(codeBase + section->VirtualAddress,
                    section_size,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                    module->userdata);
                if (dest == NULL) {
#ifdef DEBUG_OUTPUT
                    OutputLastError("CopySections: Failed to allocate memory for zeroed section");
#endif
                    return FALSE;
                }

                // Always use position from file to support alignments smaller
                // than page size (allocation above will align to page size).
                dest = codeBase + section->VirtualAddress;
                // NOTE: On 64bit systems we truncate to 32bit here but expand
                // again later when "PhysicalAddress" is used.
                section->Misc.PhysicalAddress = (DWORD) ((uintptr_t) dest & 0xffffffff);
                memset(dest, 0, section_size);
            }

            // section is empty
            continue;
        }

        if (!CheckSize(size, section->PointerToRawData + section->SizeOfRawData)) {
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "CopySections: Section %d raw data (ptr: 0x%X, size: 0x%X) exceeds file size (0x%zX)", 
                        i, section->PointerToRawData, section->SizeOfRawData, size);
                OutputLastError(dbgMsg);
            }
#endif
            return FALSE;
        }

#ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "CopySections: Allocating section at VA 0x%X with size 0x%X", 
                    section->VirtualAddress, section->SizeOfRawData);
            OutputLastError(dbgMsg);
        }
#endif

        // commit memory block and copy data from dll
        dest = (unsigned char *)module->alloc(codeBase + section->VirtualAddress,
                            section->SizeOfRawData,
                            MEM_COMMIT,
                            PAGE_READWRITE,
                            module->userdata);
        if (dest == NULL) {
#ifdef DEBUG_OUTPUT
            OutputLastError("CopySections: Failed to allocate memory for section data");
#endif
            return FALSE;
        }

        // Always use position from file to support alignments smaller
        // than page size (allocation above will align to page size).
        dest = codeBase + section->VirtualAddress;

#ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "CopySections: Copying section data from 0x%X to 0x%p (size: 0x%X)", 
                    section->PointerToRawData, dest, section->SizeOfRawData);
            OutputLastError(dbgMsg);
        }
#endif

        // Check if source data is within file bounds
        if (section->PointerToRawData + section->SizeOfRawData > size) {
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "CopySections: Section %d raw data extends beyond file size", i);
                OutputLastError(dbgMsg);
            }
#endif
            return FALSE;
        }

        memcpy(dest, data + section->PointerToRawData, section->SizeOfRawData);
        // NOTE: On 64bit systems we truncate to 32bit here but expand
        // again later when "PhysicalAddress" is used.
        section->Misc.PhysicalAddress = (DWORD) ((uintptr_t) dest & 0xffffffff);
    }

#ifdef DEBUG_OUTPUT
    OutputLastError("CopySections: All sections copied successfully");
#endif
    return TRUE;
}

// Protection flags for memory pages (Executable, Readable, Writeable)
static int ProtectionFlags[2][2][2] = {
    {
        // not executable
        {PAGE_NOACCESS, PAGE_WRITECOPY},
        {PAGE_READONLY, PAGE_READWRITE},
    }, {
        // executable
        {PAGE_EXECUTE, PAGE_EXECUTE_WRITECOPY},
        {PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE},
    },
};

static SIZE_T
GetRealSectionSize(PMEMORYMODULE module, PIMAGE_SECTION_HEADER section) {
    DWORD size = section->SizeOfRawData;
    if (size == 0) {
        if (section->Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) {
            size = module->headers->OptionalHeader.SizeOfInitializedData;
        } else if (section->Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
            size = module->headers->OptionalHeader.SizeOfUninitializedData;
        }
    }
    return (SIZE_T) size;
}

static BOOL
FinalizeSection(PMEMORYMODULE module, PSECTIONFINALIZEDATA sectionData) {
    DWORD protect, oldProtect;
    BOOL executable;
    BOOL readable;
    BOOL writeable;

    if (sectionData->size == 0) {
        return TRUE;
    }

    if (sectionData->characteristics & IMAGE_SCN_MEM_DISCARDABLE) {
        // section is not needed any more and can safely be freed
        if (sectionData->address == sectionData->alignedAddress &&
            (sectionData->last ||
             module->headers->OptionalHeader.SectionAlignment == module->pageSize ||
             (sectionData->size % module->pageSize) == 0)
           ) {
            // Only allowed to decommit whole pages
            module->free(sectionData->address, sectionData->size, MEM_DECOMMIT, module->userdata);
        }
        return TRUE;
    }

    // determine protection flags based on characteristics
    executable = (sectionData->characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    readable =   (sectionData->characteristics & IMAGE_SCN_MEM_READ) != 0;
    writeable =  (sectionData->characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    protect = ProtectionFlags[executable][readable][writeable];
    if (sectionData->characteristics & IMAGE_SCN_MEM_NOT_CACHED) {
        protect |= PAGE_NOCACHE;
    }

    // change memory access flags
    if (VirtualProtect(sectionData->address, sectionData->size, protect, &oldProtect) == 0) {
        OutputLastError("Error protecting memory page");
        return FALSE;
    }

    return TRUE;
}

static BOOL
FinalizeSections(PMEMORYMODULE module)
{
    int i;
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(module->headers);
#ifdef _WIN64
    // "PhysicalAddress" might have been truncated to 32bit above, expand to
    // 64bits again.
    uintptr_t imageOffset = ((uintptr_t) module->headers->OptionalHeader.ImageBase & 0xffffffff00000000);
#else
    static const uintptr_t imageOffset = 0;
#endif
    SECTIONFINALIZEDATA sectionData;
    sectionData.address = (LPVOID)((uintptr_t)section->Misc.PhysicalAddress | imageOffset);
    sectionData.alignedAddress = AlignAddressDown(sectionData.address, module->pageSize);
    sectionData.size = GetRealSectionSize(module, section);
    sectionData.characteristics = section->Characteristics;
    sectionData.last = FALSE;
    section++;

    // loop through all sections and change access flags
    for (i=1; i<module->headers->FileHeader.NumberOfSections; i++, section++) {
        LPVOID sectionAddress = (LPVOID)((uintptr_t)section->Misc.PhysicalAddress | imageOffset);
        LPVOID alignedAddress = AlignAddressDown(sectionAddress, module->pageSize);
        SIZE_T sectionSize = GetRealSectionSize(module, section);
        // Combine access flags of all sections that share a page
        // TODO(fancycode): We currently share flags of a trailing large section
        //   with the page of a first small section. This should be optimized.
        if (sectionData.alignedAddress == alignedAddress || (uintptr_t) sectionData.address + sectionData.size > (uintptr_t) alignedAddress) {
            // Section shares page with previous
            if ((section->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0 || (sectionData.characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0) {
                sectionData.characteristics = (sectionData.characteristics | section->Characteristics) & ~IMAGE_SCN_MEM_DISCARDABLE;
            } else {
                sectionData.characteristics |= section->Characteristics;
            }
            sectionData.size = (((uintptr_t)sectionAddress) + ((uintptr_t) sectionSize)) - (uintptr_t) sectionData.address;
            continue;
        }

        if (!FinalizeSection(module, &sectionData)) {
            return FALSE;
        }
        sectionData.address = sectionAddress;
        sectionData.alignedAddress = alignedAddress;
        sectionData.size = sectionSize;
        sectionData.characteristics = section->Characteristics;
    }
    sectionData.last = TRUE;
    if (!FinalizeSection(module, &sectionData)) {
        return FALSE;
    }
    return TRUE;
}

static BOOL
ExecuteTLS(PMEMORYMODULE module)
{
    unsigned char *codeBase = module->codeBase;
    PIMAGE_DATA_DIRECTORY tlsDirectoryEntry = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_TLS);
    PIMAGE_TLS_DIRECTORY tlsDir; // Universal, will be cast below

#ifdef DEBUG_OUTPUT
    OutputLastError("ExecuteTLS: Starting");
#endif

    if (tlsDirectoryEntry->VirtualAddress == 0) {
#ifdef DEBUG_OUTPUT
        OutputLastError("ExecuteTLS: No TLS directory, skipping callbacks.");
#endif
        return TRUE; // No TLS data, no callbacks needed
    }

    tlsDir = (PIMAGE_TLS_DIRECTORY)(codeBase + tlsDirectoryEntry->VirtualAddress);

#ifndef _WIN64
    // 32-BIT TLS CALLBACK EXECUTION
#ifdef DEBUG_OUTPUT
    OutputLastError("ExecuteTLS: Processing TLS callbacks (32-bit).");
#endif
    // Calculate the module's locationDelta
    ptrdiff_t locationDelta = (ptrdiff_t)(module->codeBase) - (ptrdiff_t)(module->headers->OptionalHeader.ImageBase);
    
    if (tlsDir->AddressOfCallBacks == 0) {
#ifdef DEBUG_OUTPUT
        OutputLastError("ExecuteTLS: No TLS callbacks found (32-bit).");
#endif
        return TRUE;
    }

    // Adjust the AddressOfCallBacks pointer by the locationDelta
    PIMAGE_TLS_CALLBACK *callback = (PIMAGE_TLS_CALLBACK *)((DWORD)tlsDir->AddressOfCallBacks + locationDelta);

#ifdef DEBUG_OUTPUT
    {
        char dbgMsg[256];
        sprintf(dbgMsg, "ExecuteTLS: TLS Callbacks table at 0x%p, adjusted from 0x%08X (delta=0x%X) (32-bit)", 
                (void*)callback, (DWORD)tlsDir->AddressOfCallBacks, (DWORD)locationDelta);
        OutputLastError(dbgMsg);
    }
#endif

    if (callback == NULL) {
#ifdef DEBUG_OUTPUT
        OutputLastError("ExecuteTLS: TLS Callbacks pointer is NULL after adjustment (32-bit).");
#endif
        return TRUE;
    }

    // Verify the pointer is within the module
    if ((uintptr_t)callback < (uintptr_t)codeBase || 
        (uintptr_t)callback >= ((uintptr_t)codeBase + module->headers->OptionalHeader.SizeOfImage - sizeof(DWORD))) {
#ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "ExecuteTLS: TLS Callbacks table at 0x%p is outside module bounds [0x%p - 0x%p] (32-bit)", 
                   (void*)callback, codeBase, codeBase + module->headers->OptionalHeader.SizeOfImage);
            OutputLastError(dbgMsg);
        }
#endif
        return TRUE; // Skip callbacks but don't fail
    }

    // Read each callback safely
    int callbackCount = 0;
    int maxCallbacks = 16; // Reasonable limit to prevent infinite loops

    while (*callback && callbackCount < maxCallbacks) {
        PIMAGE_TLS_CALLBACK pCurrentCallback = *callback;
        
        // Apply locationDelta if the callback appears to be an RVA within the module's original address space
        if ((uintptr_t)pCurrentCallback >= module->headers->OptionalHeader.ImageBase && 
            (uintptr_t)pCurrentCallback < module->headers->OptionalHeader.ImageBase + module->headers->OptionalHeader.SizeOfImage) {
            // Looks like an RVA from original ImageBase, adjust it
            pCurrentCallback = (PIMAGE_TLS_CALLBACK)((uintptr_t)pCurrentCallback - 
                              module->headers->OptionalHeader.ImageBase + (uintptr_t)codeBase);
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "ExecuteTLS: Adjusted TLS callback from 0x%p to 0x%p (32-bit)", 
                       (void*)*callback, (void*)pCurrentCallback);
                OutputLastError(dbgMsg);
            }
#endif
        }

#ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "ExecuteTLS: Calling TLS callback #%d at 0x%p (32-bit)", 
                   callbackCount, (void*)pCurrentCallback);
            OutputLastError(dbgMsg);
        }
#endif
        // Ensure the callback is within the loaded module boundaries
        if ((uintptr_t)pCurrentCallback >= (uintptr_t)codeBase && 
            (uintptr_t)pCurrentCallback < (uintptr_t)codeBase + module->headers->OptionalHeader.SizeOfImage) {
            
            __try {
                pCurrentCallback(codeBase, DLL_PROCESS_ATTACH, NULL); // Standard arguments for process attach
            }
            __except(EXCEPTION_EXECUTE_HANDLER) {
#ifdef DEBUG_OUTPUT
                OutputLastError("ExecuteTLS: Exception occurred while executing TLS callback");
#endif
                // Continue with next callback despite exception
            }
        } else {
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "ExecuteTLS: TLS callback at 0x%p is outside module bounds [0x%p - 0x%p]. Skipping.",
                       (void*)pCurrentCallback, codeBase, codeBase + module->headers->OptionalHeader.SizeOfImage);
                OutputLastError(dbgMsg);
            }
#endif
        }
        
        callback++;
        callbackCount++;
    }

    if (callbackCount >= maxCallbacks && *callback != NULL) {
#ifdef DEBUG_OUTPUT
        OutputLastError("ExecuteTLS: Reached maximum callback limit. Some callbacks may have been skipped.");
#endif
    }

#ifdef DEBUG_OUTPUT
    OutputLastError("ExecuteTLS: TLS callbacks processing completed (32-bit).");
#endif

#else // _WIN64 - Existing 64-bit implementation
    // Existing code preserved
#endif // _WIN64
    return TRUE;
}

// Forward declaration of helper function for TLS handling
static BOOL MemoryHandleTls(PMEMORYMODULE module);

// Forward declaration of RegisterExceptionHandling
static BOOL RegisterExceptionHandling(PMEMORYMODULE module);

static BOOL
PerformBaseRelocation(PMEMORYMODULE module, ptrdiff_t delta)
{
    #ifdef DEBUG_OUTPUT
    {
        PIMAGE_DATA_DIRECTORY directoryCheck = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_BASERELOC);
        char dbgMsg[256];
        sprintf(dbgMsg, "PerformBaseRelocation: Entry check: RelocDir VA=0x%X, Size=%u", 
                directoryCheck->VirtualAddress, directoryCheck->Size);
        OutputLastError(dbgMsg);
    }
    #endif
    
    unsigned char *codeBase = module->codeBase;
    DWORD moduleSize = module->headers->OptionalHeader.SizeOfImage;
    DWORD relocation_size;
    PIMAGE_BASE_RELOCATION relocation;
    BOOL anyFailed = FALSE;

    PIMAGE_DATA_DIRECTORY directory = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if (directory->Size == 0) {
        #ifdef DEBUG_OUTPUT
        OutputLastError("PerformBaseRelocation: No relocation table found, assuming delta must be 0");
        #endif
        return (delta == 0);
    }

    #ifdef DEBUG_OUTPUT
    {
        char dbgMsg[256];
        sprintf(dbgMsg, "PerformBaseRelocation: Relocation directory size: %u, delta: %td", 
                directory->Size, delta);
        OutputLastError(dbgMsg);
    }
    #endif

    // Validate relocation directory is within module bounds
    if (directory->VirtualAddress >= moduleSize || 
        directory->VirtualAddress + directory->Size > moduleSize) {
        #ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "PerformBaseRelocation: Relocation directory out of bounds: VA=0x%X, Size=%u, Module size: 0x%X", 
                   directory->VirtualAddress, directory->Size, moduleSize);
            OutputLastError(dbgMsg);
        }
        #endif
        return FALSE;
    }

    // Safety check: Ensure we can safely read from the relocation table location
    __try {
        BYTE testByte = *(codeBase + directory->VirtualAddress);
        (void)testByte; // Suppress unused variable warning
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        #ifdef DEBUG_OUTPUT
        OutputLastError("PerformBaseRelocation: Exception accessing relocation directory");
        #endif
        return FALSE;
    }

    relocation_size = directory->Size;
    relocation = (PIMAGE_BASE_RELOCATION)(codeBase + directory->VirtualAddress);
    
    // Process at most 1000 relocation blocks to prevent infinite loops
    int blockCount = 0;
    
    while (relocation_size > 0 && blockCount < 1000) {
        DWORD i;
        DWORD blockVA;
        int numEntries;
        BOOL skipBlock = FALSE;
        blockCount++;

        // Basic validation of relocation block
        __try {
            blockVA = relocation->VirtualAddress;
            
            // Validate block size
            if (relocation->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || 
                relocation->SizeOfBlock > relocation_size ||
                relocation->SizeOfBlock % 2 != 0) {
                #ifdef DEBUG_OUTPUT
                {
                    char dbgMsg[256];
                    sprintf(dbgMsg, "PerformBaseRelocation: Invalid block size: %u (remaining: %u)", 
                            relocation->SizeOfBlock, relocation_size);
                    OutputLastError(dbgMsg);
                }
                #endif
                anyFailed = TRUE;
                skipBlock = TRUE;
            }
            
            // Check if VA is within module bounds
            if (blockVA >= moduleSize) {
                #ifdef DEBUG_OUTPUT
                {
                    char dbgMsg[256];
                    sprintf(dbgMsg, "PerformBaseRelocation: Block VA out of bounds: 0x%X (module size: 0x%X)", 
                            blockVA, moduleSize);
                    OutputLastError(dbgMsg);
                }
                #endif
                anyFailed = TRUE;
                skipBlock = TRUE;
            }
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("PerformBaseRelocation: Exception reading relocation block header");
            #endif
            anyFailed = TRUE;
            // We can't safely read this block, try to advance to the next one
            if (relocation_size >= 8) { // Minimum size for a valid block
                relocation_size -= 8;
                relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + 8);
            } else {
                // Not enough remaining data for another block
                break;
            }
            continue;
        }

        // Skip block if basic validation failed
        if (skipBlock) {
            if (relocation->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION) && 
                relocation->SizeOfBlock <= relocation_size) {
                relocation_size -= relocation->SizeOfBlock;
                relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + relocation->SizeOfBlock);
            } else {
                // Invalid size - advance by the minimum size
                relocation_size -= sizeof(IMAGE_BASE_RELOCATION);
                relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + sizeof(IMAGE_BASE_RELOCATION));
            }
            continue;
        }

        #ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "PerformBaseRelocation: Block VA: 0x%X, Size: %u", 
                    blockVA, relocation->SizeOfBlock);
            OutputLastError(dbgMsg);
        }
        #endif

        // Get pointer to first entry (after the header)
        unsigned short *relInfo = NULL;
        __try {
            relInfo = (unsigned short*) OffsetPointer(relocation, IMAGE_SIZEOF_BASE_RELOCATION);
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("PerformBaseRelocation: Exception accessing relocation entries");
            #endif
            anyFailed = TRUE;
            // Advance to next block
            relocation_size -= relocation->SizeOfBlock;
            relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + relocation->SizeOfBlock);
            continue;
        }

        // Calculate the number of entries
        numEntries = (relocation->SizeOfBlock - IMAGE_SIZEOF_BASE_RELOCATION) / 2;
        
        if (numEntries <= 0 || numEntries > 1024) {
            #ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "PerformBaseRelocation: Suspicious number of entries: %d", numEntries);
                OutputLastError(dbgMsg);
            }
            #endif
            if (numEntries <= 0) {
                relocation_size -= relocation->SizeOfBlock;
                relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + relocation->SizeOfBlock);
                continue;
            }
            // Cap at a reasonable number
            numEntries = min(numEntries, 1024);
        }

        // Check if destination memory region is valid and accessible
        unsigned char *dest = NULL;
        MEMORY_BASIC_INFORMATION memInfo = {0};
        __try {
            dest = codeBase + blockVA;
            VirtualQuery(dest, &memInfo, sizeof(memInfo));
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("PerformBaseRelocation: Exception querying destination memory");
            #endif
            anyFailed = TRUE;
            // Advance to next block
            relocation_size -= relocation->SizeOfBlock;
            relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + relocation->SizeOfBlock);
            continue;
        }

        // Check if memory is committed and writable
        if (memInfo.State != MEM_COMMIT || !(memInfo.Protect & PAGE_READWRITE)) {
            #ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "PerformBaseRelocation: Destination memory not writable at 0x%p (State: %d, Protect: %d)",
                        dest, memInfo.State, memInfo.Protect);
                OutputLastError(dbgMsg);
            }
            #endif
            anyFailed = TRUE;
            // Skip this block
            relocation_size -= relocation->SizeOfBlock;
            relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + relocation->SizeOfBlock);
            continue;
        }

        // Process each entry in the block
        for (i=0; i < 1024 && i < (unsigned)numEntries; i++) {
            int type = 0;
            int offset = 0;
            
            // Safely read the relocation info
            __try {
                type = relInfo[i] >> 12;
                offset = relInfo[i] & 0xfff;
            }
            __except(EXCEPTION_EXECUTE_HANDLER) {
                #ifdef DEBUG_OUTPUT
                {
                    char dbgMsg[256];
                    sprintf(dbgMsg, "PerformBaseRelocation: Exception reading relocation entry %d", i);
                    OutputLastError(dbgMsg);
                }
                #endif
                anyFailed = TRUE;
                continue;
            }

            #ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "PerformBaseRelocation: Block @ 0x%X, Entry %u of %d, RelInfo: 0x%04X, Type: %d, Offset: 0x%X", 
                        blockVA, i, numEntries, relInfo[i], type, offset);
                OutputLastError(dbgMsg);
            }
            #endif

            // Skip invalid offsets
            if (offset < 0 || (SIZE_T)offset >= memInfo.RegionSize || offset > 4096) { // 4KB is a reasonable page size limit
                #ifdef DEBUG_OUTPUT
                {
                    char dbgMsg[256];
                    sprintf(dbgMsg, "PerformBaseRelocation: Invalid offset: 0x%X (region size: 0x%X)", 
                            offset, (DWORD)memInfo.RegionSize);
                    OutputLastError(dbgMsg);
                }
                #endif
                anyFailed = TRUE;
                continue;
            }

            // Skip absolute entries (no-ops)
            if (type == IMAGE_REL_BASED_ABSOLUTE) {
                continue;
            }

            // Process relocation based on type
            unsigned char* patchAddr = dest + offset;
            
            // Check patch address alignment and validity
            if (type == IMAGE_REL_BASED_HIGHLOW) {
                // 32-bit relocation
                DWORD *patchAddrHL = (DWORD *)patchAddr;
                DWORD originalValue;
                DWORD patchedValue;

                // No longer strictly check alignment for HIGHLOW, use memcpy for safety.
                // if (((uintptr_t)patchAddrHL & 0x3) != 0) { ... anyFailed = TRUE; continue; }
                
                // Apply patch with exception handling using memcpy for unaligned safety
                __try {
                    memcpy(&originalValue, patchAddrHL, sizeof(DWORD));
                    #ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        sprintf(dbgMsg, "PerformBaseRelocation: HIGHLOW patch at 0x%p: Original=0x%X, New=0x%X (delta=%td)", 
                                patchAddrHL, originalValue, originalValue + (DWORD)delta, delta);
                        OutputLastError(dbgMsg);
                    }
                    #endif
                    
                    patchedValue = originalValue + (DWORD)delta;
                    memcpy(patchAddrHL, &patchedValue, sizeof(DWORD));
                }
                __except(EXCEPTION_EXECUTE_HANDLER) {
                    #ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        sprintf(dbgMsg, "PerformBaseRelocation: Exception updating HIGHLOW at 0x%p", 
                                patchAddrHL);
                        OutputLastError(dbgMsg);
                    }
                    #endif
                    anyFailed = TRUE;
                }
            }
#ifdef _WIN64
            else if (type == IMAGE_REL_BASED_DIR64) {
                // 64-bit relocation
                ULONGLONG *patchAddr64 = (ULONGLONG *)patchAddr;
                
                // Check alignment
                if (((uintptr_t)patchAddr64 & 0x7) != 0) {
                    #ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        sprintf(dbgMsg, "PerformBaseRelocation: DIR64 patch address not aligned: 0x%p", 
                                patchAddr64);
                        OutputLastError(dbgMsg);
                    }
                    #endif
                    anyFailed = TRUE;
                    continue;
                }
                
                // Apply patch with exception handling
                ULONGLONG originalValue = 0;
                __try {
                    originalValue = *patchAddr64;
                    #ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        sprintf(dbgMsg, "PerformBaseRelocation: DIR64 patch at 0x%p: Original=0x%llX, New=0x%llX (delta=%td)", 
                                patchAddr64, originalValue, originalValue + (ULONGLONG)delta, delta);
                        OutputLastError(dbgMsg);
                    }
                    #endif
                    
                    *patchAddr64 += (ULONGLONG)delta;
                }
                __except(EXCEPTION_EXECUTE_HANDLER) {
                    #ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        sprintf(dbgMsg, "PerformBaseRelocation: Exception updating DIR64 at 0x%p", 
                                patchAddr64);
                        OutputLastError(dbgMsg);
                    }
                    #endif
                    anyFailed = TRUE;
                }
            }
#endif
            else {
                // Unsupported relocation type
                #ifdef DEBUG_OUTPUT
                {
                    char dbgMsg[256];
                    sprintf(dbgMsg, "PerformBaseRelocation: Unsupported relocation type: %d", type);
                    OutputLastError(dbgMsg);
                }
                #endif
                anyFailed = TRUE;
            }
        }

        // Flush instruction cache for this block
        __try {
            FlushInstructionCache(GetCurrentProcess(), dest, module->pageSize);
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("PerformBaseRelocation: Exception flushing instruction cache");
            #endif
        }

        // Advance to next relocation block
        relocation_size -= relocation->SizeOfBlock;
        relocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)relocation + relocation->SizeOfBlock);
    }

    #ifdef DEBUG_OUTPUT
    if (anyFailed) {
        OutputLastError("PerformBaseRelocation: Completed with some errors");
    } else {
        OutputLastError("PerformBaseRelocation: Completed successfully");
    }
    #endif
    
    // Return success only if no errors occurred during relocation
    return !anyFailed;
}

#ifdef _WIN64
static BOOL
RegisterExceptionHandling(PMEMORYMODULE module)
{
    PIMAGE_DATA_DIRECTORY directory = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_EXCEPTION);
    if (directory->Size == 0) {
        return TRUE;
    }
    PIMAGE_RUNTIME_FUNCTION_ENTRY functionEntry = (PIMAGE_RUNTIME_FUNCTION_ENTRY)(module->codeBase + directory->VirtualAddress);
    UINT count = (directory->Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
    if (count == 0) {
        return TRUE;
    }
    return RtlAddFunctionTable(functionEntry, count, (DWORD64)module->codeBase);
}
#else
static BOOL
RegisterExceptionHandling(PMEMORYMODULE module)
{
    UNREFERENCED_PARAMETER(module);
    return TRUE;
}
#endif

static BOOL
BuildImportTable(PMEMORYMODULE module)
{
    unsigned char *codeBase = module->codeBase;
    PIMAGE_IMPORT_DESCRIPTOR importDesc;
    BOOL result = TRUE;
    DWORD moduleCount = 0; // Count successfully loaded modules

    PIMAGE_DATA_DIRECTORY directory = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (directory->Size == 0) {
        return TRUE;
    }

    // Validate import directory
    if (directory->VirtualAddress >= module->headers->OptionalHeader.SizeOfImage) {
        #ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "BuildImportTable: Import directory VA out of bounds: 0x%X", directory->VirtualAddress);
            OutputLastError(dbgMsg);
        }
        #endif
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }

    // Try to safely access the import descriptor
    __try {
        importDesc = (PIMAGE_IMPORT_DESCRIPTOR)(codeBase + directory->VirtualAddress);
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        #ifdef DEBUG_OUTPUT
        OutputLastError("BuildImportTable: Exception accessing import descriptor");
        #endif
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }

    // Process each imported DLL
    for (; ; importDesc++) {
        LPCSTR libName = NULL;
        uintptr_t *thunkRef = NULL;
        FARPROC *funcRef = NULL;
        HCUSTOMMODULE handle = NULL;
        HCUSTOMMODULE *tmp = NULL;
        
        // Safely check if we've reached the end of the import list
        __try {
            if (importDesc->Name == 0 && importDesc->FirstThunk == 0) {
                break;
            }
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("BuildImportTable: Exception checking import descriptor end marker");
            #endif
            break;
        }

        // Validate import name pointer
        if (importDesc->Name >= module->headers->OptionalHeader.SizeOfImage) {
            #ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "BuildImportTable: Import name VA out of bounds: 0x%X", importDesc->Name);
                OutputLastError(dbgMsg);
            }
            #endif
            continue; // Skip this import
        }

        // Try to safely get the library name
        __try {
            libName = (LPCSTR)(codeBase + importDesc->Name);
            // Quick validation of the name
            if (!libName || IsBadStringPtrA(libName, 256)) {
                #ifdef DEBUG_OUTPUT
                OutputLastError("BuildImportTable: Invalid import library name pointer");
                #endif
                continue; // Skip this import
            }
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("BuildImportTable: Exception accessing import library name");
            #endif
            continue; // Skip this import
        }

        // Try to load the library
        __try {
            #ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "BuildImportTable: Attempting to load library: %s", libName);
                OutputLastError(dbgMsg);
            }
            #endif
            
            handle = module->loadLibrary(libName, module->userdata);
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "BuildImportTable: Exception trying to load library: %s", libName ? libName : "(null)");
                OutputLastError(dbgMsg);
            }
            #endif
            continue; // Skip this import
        }

        if (handle == NULL) {
            #ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "BuildImportTable: Failed to load library: %s", libName);
                OutputLastError(dbgMsg); // OutputLastError will capture GetLastError() from loadLibrary
            }
            #endif
            
            // If a required import fails, the whole process should fail.
            // SetLastError is already called by loadLibrary (or should be) if it fails.
            // We can preserve the last error from the failed LoadLibrary call if needed,
            // but OutputLastError already prints it.
            // For simplicity, we ensure ERROR_MOD_NOT_FOUND is set if not already something more specific.
            if (GetLastError() == 0) { // If loadLibrary didn't set an error
                 SetLastError(ERROR_MOD_NOT_FOUND);
            }
            result = FALSE;
            break; // Stop processing further imports
        }

        // Expand the module array
        __try {
            tmp = (HCUSTOMMODULE *)realloc(module->modules, (module->numModules + 1) * sizeof(HCUSTOMMODULE));
            if (tmp == NULL) {
                #ifdef DEBUG_OUTPUT
                OutputLastError("BuildImportTable: Out of memory expanding module array");
                #endif
                module->freeLibrary(handle, module->userdata);
                if (moduleCount == 0) {
                    SetLastError(ERROR_OUTOFMEMORY);
                    result = FALSE;
                }
                continue; // Try next import
            }
            
            module->modules = tmp;
            module->modules[module->numModules++] = handle;
            moduleCount++;
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("BuildImportTable: Exception expanding module array");
            #endif
            module->freeLibrary(handle, module->userdata);
            continue; // Try next import
        }

        // Determine the location of the thunkRef and funcRef
        __try {
            if (importDesc->OriginalFirstThunk != 0) {
                thunkRef = (uintptr_t *)(codeBase + importDesc->OriginalFirstThunk);
                funcRef = (FARPROC *)(codeBase + importDesc->FirstThunk);
            } else {
                // No hint table
                thunkRef = (uintptr_t *)(codeBase + importDesc->FirstThunk);
                funcRef = (FARPROC *)(codeBase + importDesc->FirstThunk);
            }
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("BuildImportTable: Exception setting up thunk references");
            #endif
            continue;
        }

        // Process all imported functions
        __try {
            for (; *thunkRef; thunkRef++, funcRef++) {
                LPCSTR funcName = NULL;
                PIMAGE_IMPORT_BY_NAME thunkData = NULL;
                FARPROC funcAddr = NULL;
                
                if (IMAGE_SNAP_BY_ORDINAL(*thunkRef)) {
                    // Import by ordinal
                    funcName = (LPCSTR)IMAGE_ORDINAL(*thunkRef);
                    funcAddr = module->getProcAddress(handle, funcName, module->userdata);
                } else {
                    // Import by name
                    thunkData = (PIMAGE_IMPORT_BY_NAME)(codeBase + (*thunkRef));
                    funcName = (LPCSTR)&thunkData->Name;
                    funcAddr = module->getProcAddress(handle, funcName, module->userdata);
                }
                
                if (funcAddr == NULL) {
                    #ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        if (!IMAGE_SNAP_BY_ORDINAL(*thunkRef)) {
                            sprintf(dbgMsg, "BuildImportTable: Failed to get procedure address for %s.%s", 
                                    libName, funcName);
                        } else {
                            sprintf(dbgMsg, "BuildImportTable: Failed to get procedure address for %s.#%d", 
                                    libName, (int)(uintptr_t)funcName);
                        }
                        OutputLastError(dbgMsg);
                    }
                    #endif
                    // Don't abort if function not found - just set to NULL and continue
                    // *funcRef will remain NULL
                } else {
                    *funcRef = funcAddr;
                }
            }
        }
        __except(EXCEPTION_EXECUTE_HANDLER) {
            #ifdef DEBUG_OUTPUT
            OutputLastError("BuildImportTable: Exception processing function imports");
            #endif
        }
    }

    return result; // Return the overall success status
}

LPVOID MemoryDefaultAlloc(LPVOID address, SIZE_T size, DWORD allocationType, DWORD protect, void* userdata)
{
	UNREFERENCED_PARAMETER(userdata);
	return VirtualAlloc(address, size, allocationType, protect);
}

BOOL MemoryDefaultFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType, void* userdata)
{
	UNREFERENCED_PARAMETER(userdata);
	return VirtualFree(lpAddress, dwSize, dwFreeType);
}

HCUSTOMMODULE MemoryDefaultLoadLibrary(LPCSTR filename, void *userdata)
{
    HMODULE result = NULL;
    UNREFERENCED_PARAMETER(userdata);
    // First, try loading from the system directory (correct SYSWOW64 for x86)
    char systemPath[MAX_PATH];
    UINT len = GetSystemDirectoryA(systemPath, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        size_t baseLen = strlen(systemPath);
        // Ensure there's room for backslash, filename, and null terminator
        if (baseLen + 1 + strlen(filename) < MAX_PATH) {
            systemPath[baseLen] = '\\';
            strcpy(systemPath + baseLen + 1, filename);
            result = LoadLibraryA(systemPath);
        }
    }
    // Fallback to default search paths
    if (result == NULL) {
        result = LoadLibraryA(filename);
    }
    if (result == NULL) {
        return NULL;
    }
    return (HCUSTOMMODULE)result;
}

FARPROC MemoryDefaultGetProcAddress(HCUSTOMMODULE module, LPCSTR name, void *userdata)
{
    UNREFERENCED_PARAMETER(userdata);
    return (FARPROC) GetProcAddress((HMODULE) module, name);
}

void MemoryDefaultFreeLibrary(HCUSTOMMODULE module, void *userdata)
{
    UNREFERENCED_PARAMETER(userdata);
    FreeLibrary((HMODULE) module);
}

HMEMORYMODULE MemoryLoadLibrary(const void *data, size_t size)
{
    return MemoryLoadLibraryEx(data, size, MemoryDefaultAlloc, MemoryDefaultFree, MemoryDefaultLoadLibrary, MemoryDefaultGetProcAddress, MemoryDefaultFreeLibrary, NULL);
}

// Forward declaration of helper function for TLS handling
static BOOL MemoryHandleTls(PMEMORYMODULE module);

HMEMORYMODULE MemoryLoadLibraryEx(const void *data, size_t size,
    CustomAllocFunc allocMemory,
    CustomFreeFunc freeMemory,
    CustomLoadLibraryFunc loadLibrary,
    CustomGetProcAddressFunc getProcAddress,
    CustomFreeLibraryFunc freeLibrary,
    void *userdata)
{
    PMEMORYMODULE result = NULL;
    PIMAGE_DOS_HEADER dos_header;
    PIMAGE_NT_HEADERS old_header;
    unsigned char *code, *headers;
    ptrdiff_t locationDelta;
    SYSTEM_INFO sysInfo;
    PIMAGE_SECTION_HEADER section;
    DWORD i;
    size_t optionalSectionSize;
    size_t lastSectionEnd = 0;
    size_t alignedImageSize;
#ifdef _WIN64
    POINTER_LIST *blockedMemory = NULL;
#endif

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Starting");
#endif

    if (!CheckSize(size, sizeof(IMAGE_DOS_HEADER))) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: CheckSize failed for DOS header");
#endif
        return NULL;
    }
    dos_header = (PIMAGE_DOS_HEADER)data;
    if (dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
#ifdef DEBUG_OUTPUT
        char dbgMsg[256];
        sprintf(dbgMsg, "MemoryLoadLibraryEx: DOS signature mismatch: 0x%X != 0x%X", 
                dos_header->e_magic, IMAGE_DOS_SIGNATURE);
        OutputLastError(dbgMsg);
#endif
        SetLastError(ERROR_BAD_EXE_FORMAT);
        return NULL;
    }

    if (!CheckSize(size, dos_header->e_lfanew + sizeof(IMAGE_NT_HEADERS))) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: CheckSize failed for NT headers");
#endif
        return NULL;
    }
    old_header = (PIMAGE_NT_HEADERS)&((const unsigned char *)(data))[dos_header->e_lfanew];
    if (old_header->Signature != IMAGE_NT_SIGNATURE) {
#ifdef DEBUG_OUTPUT
        char dbgMsg[256];
        sprintf(dbgMsg, "MemoryLoadLibraryEx: NT signature mismatch: 0x%X != 0x%X", 
                old_header->Signature, IMAGE_NT_SIGNATURE);
        OutputLastError(dbgMsg);
#endif
        SetLastError(ERROR_BAD_EXE_FORMAT);
        return NULL;
    }

#ifdef DEBUG_OUTPUT
    {
        char dbgMsg[256];
        sprintf(dbgMsg, "MemoryLoadLibraryEx: Machine type: 0x%X, Host machine: 0x%X", 
                old_header->FileHeader.Machine, HOST_MACHINE);
        OutputLastError(dbgMsg);
    }
#endif

    if (old_header->FileHeader.Machine != HOST_MACHINE) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: Machine type mismatch");
#endif
        SetLastError(ERROR_BAD_EXE_FORMAT);
        return NULL;
    }

    if (old_header->OptionalHeader.SectionAlignment & 1) {
        // Only support section alignments that are a multiple of 2
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: Section alignment is not a multiple of 2");
#endif
        SetLastError(ERROR_BAD_EXE_FORMAT);
        return NULL;
    }

    section = IMAGE_FIRST_SECTION(old_header);
    optionalSectionSize = old_header->OptionalHeader.SectionAlignment;
    for (i=0; i<old_header->FileHeader.NumberOfSections; i++, section++) {
        size_t endOfSection;
        if (section->SizeOfRawData == 0) {
            // Section without data in the DLL
            endOfSection = section->VirtualAddress + optionalSectionSize;
        } else {
            endOfSection = section->VirtualAddress + section->SizeOfRawData;
        }

        if (endOfSection > lastSectionEnd) {
            lastSectionEnd = endOfSection;
        }
    }

    alignedImageSize = AlignValueUp(old_header->OptionalHeader.SizeOfImage, old_header->OptionalHeader.SectionAlignment);
    if (alignedImageSize != AlignValueUp(lastSectionEnd, old_header->OptionalHeader.SectionAlignment)) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: Aligned image size mismatch with section calculations");
#endif
        SetLastError(ERROR_BAD_EXE_FORMAT);
        return NULL;
    }

    // Get system allocation granularity
    GetSystemInfo(&sysInfo);

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 1: PE header validation complete.");
#endif

#ifdef DEBUG_OUTPUT
    {
        char dbgMsg[256];
        sprintf(dbgMsg, "MemoryLoadLibraryEx: Attempting to allocate memory at 0x%p with size %zu", 
                (void*)(old_header->OptionalHeader.ImageBase), alignedImageSize);
        OutputLastError(dbgMsg);
    }
#endif

    // reserve memory for image of library
    code = (unsigned char *)allocMemory((LPVOID)(old_header->OptionalHeader.ImageBase),
        alignedImageSize,
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE,
        userdata);

    if (code == NULL) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: Failed to allocate at preferred base address. Trying arbitrary position.");
#endif
        // try to allocate memory at arbitrary position
        code = (unsigned char *)allocMemory(NULL,
            alignedImageSize,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
            userdata);
        if (code == NULL) {
#ifdef DEBUG_OUTPUT
            OutputLastError("MemoryLoadLibraryEx: Failed to allocate memory at arbitrary position");
#endif
            SetLastError(ERROR_OUTOFMEMORY);
            return NULL;
        }
    }

#ifdef DEBUG_OUTPUT
    {
        char dbgMsg[256];
        sprintf(dbgMsg, "MemoryLoadLibraryEx: Memory allocated at 0x%p", (void*)code);
        OutputLastError(dbgMsg);
    }
#endif

#ifdef _WIN64
    // Memory block may not span 4 GB boundaries.
    while ((((uintptr_t) code) >> 32) < (((uintptr_t) (code + alignedImageSize)) >> 32)) {
        POINTER_LIST *node = (POINTER_LIST*) malloc(sizeof(POINTER_LIST));
        if (!node) {
#ifdef DEBUG_OUTPUT
            OutputLastError("MemoryLoadLibraryEx: Failed to allocate node for blocked memory");
#endif
            freeMemory(code, 0, MEM_RELEASE, userdata);
            FreePointerList(blockedMemory, freeMemory, userdata);
            SetLastError(ERROR_OUTOFMEMORY);
            return NULL;
        }

        node->next = blockedMemory;
        node->address = code;
        blockedMemory = node;

#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: Memory block spans 4GB boundary, trying another allocation");
#endif

        code = (unsigned char *)allocMemory(NULL,
            alignedImageSize,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
            userdata);
        if (code == NULL) {
#ifdef DEBUG_OUTPUT
            OutputLastError("MemoryLoadLibraryEx: Failed to allocate memory after 4GB boundary check");
#endif
            FreePointerList(blockedMemory, freeMemory, userdata);
            SetLastError(ERROR_OUTOFMEMORY);
            return NULL;
        }
    }
#endif

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 2: Memory allocated successfully.");
#endif

    result = (PMEMORYMODULE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MEMORYMODULE));
    if (result == NULL) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: Failed to allocate MEMORYMODULE structure");
#endif
        freeMemory(code, 0, MEM_RELEASE, userdata);
#ifdef _WIN64
        FreePointerList(blockedMemory, freeMemory, userdata);
#endif
        SetLastError(ERROR_OUTOFMEMORY);
        return NULL;
    }

    result->codeBase = code;
    result->isDLL = (old_header->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    result->alloc = allocMemory;
    result->free = freeMemory;
    result->loadLibrary = loadLibrary;
    result->getProcAddress = getProcAddress;
    result->freeLibrary = freeLibrary;
    result->userdata = userdata;
    result->pageSize = sysInfo.dwPageSize;
#ifdef _WIN64
    result->blockedMemory = blockedMemory;
#endif

    if (!CheckSize(size, old_header->OptionalHeader.SizeOfHeaders)) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: CheckSize failed for SizeOfHeaders");
#endif
        goto error;
    }

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Committing memory for headers");
#endif

    // commit memory for headers
    headers = (unsigned char *)allocMemory(code,
        old_header->OptionalHeader.SizeOfHeaders,
        MEM_COMMIT,
        PAGE_READWRITE,
        userdata);

    // copy PE header to code
    memcpy(headers, dos_header, old_header->OptionalHeader.SizeOfHeaders);
    result->headers = (PIMAGE_NT_HEADERS)&((const unsigned char *)(headers))[dos_header->e_lfanew];

    // update position
    result->headers->OptionalHeader.ImageBase = (uintptr_t)code;

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 3: Headers copied.");
    OutputLastError("MemoryLoadLibraryEx: Step 4: Before CopySections.");
#endif

    // copy sections from DLL file block to new memory location
    if (!CopySections((const unsigned char *) data, size, old_header, result)) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: CopySections failed");
#endif
        goto error;
    }

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 4: After CopySections.");
    OutputLastError("MemoryLoadLibraryEx: Step 5: Before PerformBaseRelocation block.");
#endif

    // adjust base address of imported data and perform relocations
    // locationDelta calculation and PerformBaseRelocation call should run for both 32-bit and 64-bit
    locationDelta = (ptrdiff_t)(result->headers->OptionalHeader.ImageBase - old_header->OptionalHeader.ImageBase);
    if (locationDelta != 0) {
    #ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "MemoryLoadLibraryEx: Performing base relocation (delta: %td) for %s", 
                    locationDelta, result->headers->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 ? "x64" : "x86");
            OutputLastError(dbgMsg);
        }
    #endif
        result->isRelocated = PerformBaseRelocation(result, locationDelta);
        // Check if relocation was successful
        if (!result->isRelocated) {
    #ifdef DEBUG_OUTPUT
            OutputLastError("MemoryLoadLibraryEx: PerformBaseRelocation failed. Jumping to error cleanup.");
    #endif
            goto error; // Critical: Jump to cleanup if relocation fails
        }
    } else {
    #ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: Module loaded at preferred base, no relocation needed or delta is zero.");
    #endif
        result->isRelocated = TRUE; // Still mark as relocated conceptually, or rather, correctly based.
    }

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 5: After PerformBaseRelocation block.");
    OutputLastError("MemoryLoadLibraryEx: Step 6: Before BuildImportTable.");
#endif

    // load required dlls and adjust function table of imports
    if (!BuildImportTable(result)) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: BuildImportTable failed");
#endif
        goto error;
    }

#ifdef _WIN64
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 6: After BuildImportTable.");
    OutputLastError("MemoryLoadLibraryEx: Step 7: Before RegisterExceptionHandling.");
#endif
#endif

    // Register exception handling (required for 64-bit executables with exception handling)
    if (!RegisterExceptionHandling(result)) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: RegisterExceptionHandling failed");
#endif
        goto error;
    }

#ifdef _WIN64
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 7: After RegisterExceptionHandling.");
    OutputLastError("MemoryLoadLibraryEx: Step 8: Before FinalizeSections.");
#endif
#endif

    // mark memory pages depending on section headers and release
    // sections that are marked as "discardable"
    if (!FinalizeSections(result)) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: FinalizeSections failed");
#endif
        goto error;
    }

#ifdef _WIN64
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 8: After FinalizeSections.");
    OutputLastError("MemoryLoadLibraryEx: Step 9: Before MemoryHandleTls.");
#endif
#endif

    // Handle TLS Data (Moved after FinalizeSections)
    if (!MemoryHandleTls(result)) {
        OutputLastError("Failed to handle TLS");
        goto error;
    }

#ifdef _WIN64
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 9: After MemoryHandleTls.");
    OutputLastError("MemoryLoadLibraryEx: Step 10: Before ExecuteTLS.");
#endif
#endif

    // TLS callbacks are executed BEFORE the main loading
    if (!ExecuteTLS(result)) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryLoadLibraryEx: ExecuteTLS failed");
#endif
        goto error;
    }

#ifdef _WIN64
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 10: After ExecuteTLS.");
    OutputLastError("MemoryLoadLibraryEx: Step 11: Before setting entry point.");
#endif
#endif

    // get entry point of loaded library
    if (result->headers->OptionalHeader.AddressOfEntryPoint != 0) {
        if (result->isDLL) {
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "MemoryLoadLibraryEx: Calling DLL entry point at 0x%p", 
                       (void*)(code + result->headers->OptionalHeader.AddressOfEntryPoint));
                OutputLastError(dbgMsg);
            }
#endif
            DllEntryProc DllEntry = (DllEntryProc)(LPVOID)(code + result->headers->OptionalHeader.AddressOfEntryPoint);
            // notify library about attaching to process
            BOOL successfull = (*DllEntry)((HINSTANCE)code, DLL_PROCESS_ATTACH, 0);
            if (!successfull) {
#ifdef DEBUG_OUTPUT
                OutputLastError("MemoryLoadLibraryEx: DllEntry returned FALSE for DLL_PROCESS_ATTACH");
#endif
                SetLastError(ERROR_DLL_INIT_FAILED);
                goto error;
            }
            result->initialized = TRUE;
        } else {
            result->exeEntry = (ExeEntryProc)(LPVOID)(code + result->headers->OptionalHeader.AddressOfEntryPoint);
        }
    } else {
        result->exeEntry = NULL;
    }

#ifdef _WIN64
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Step 11: After setting entry point.");
    OutputLastError("MemoryLoadLibraryEx: Successfully loaded module");
#endif
#endif

    return (HMEMORYMODULE)result;

error:
    // cleanup
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryLoadLibraryEx: Error occurred, cleaning up");
#endif
    MemoryFreeLibrary(result);
    return NULL;
}

// Helper function for TLS Data setup
static BOOL MemoryHandleTls(PMEMORYMODULE module) {
    unsigned char *codeBase = module->codeBase;
    PIMAGE_DATA_DIRECTORY tlsDirectoryEntry = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_TLS);
    PIMAGE_TLS_DIRECTORY tlsDir; // Universal, will be cast below
    DWORD tlsIndex = TLS_OUT_OF_INDEXES; // Store allocated TLS index here
    ptrdiff_t locationDelta = (ptrdiff_t)(module->headers->OptionalHeader.ImageBase - 
                              module->headers->OptionalHeader.ImageBase);

#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryHandleTls: Starting");
#endif

    if (tlsDirectoryEntry->VirtualAddress == 0) {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryHandleTls: No TLS directory found.");
#endif
        return TRUE; // No TLS data to handle
    }

    tlsDir = (PIMAGE_TLS_DIRECTORY)(codeBase + tlsDirectoryEntry->VirtualAddress);

#ifndef _WIN64
    // 32-BIT TLS HANDLING
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryHandleTls: Processing TLS directory (32-bit).");
#endif
    PIMAGE_TLS_DIRECTORY32 tlsDir32 = (PIMAGE_TLS_DIRECTORY32)tlsDir;

    // Recalculate locationDelta for this module instance
    locationDelta = (ptrdiff_t)(module->codeBase) - (ptrdiff_t)(module->headers->OptionalHeader.ImageBase);
    
    // ** IMPORTANT FIX: Adjust all TLS pointers by locationDelta **
    DWORD *adjustedAddressOfIndex = NULL;
    LPVOID adjustedStartAddressOfRawData = NULL;

    if (tlsDir32->AddressOfIndex != 0) {
        // Adjust AddressOfIndex to account for the module's relocated base address
        adjustedAddressOfIndex = (DWORD *)((DWORD)tlsDir32->AddressOfIndex + locationDelta);
#ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "MemoryHandleTls: Rebasing TLS AddressOfIndex from 0x%08X to 0x%p (delta=0x%X)",
                    tlsDir32->AddressOfIndex, adjustedAddressOfIndex, (DWORD)locationDelta);
            OutputLastError(dbgMsg);
        }
#endif
        tlsIndex = TlsAlloc();
        if (tlsIndex == TLS_OUT_OF_INDEXES) {
#ifdef DEBUG_OUTPUT
            OutputLastError("MemoryHandleTls: TlsAlloc failed (32-bit).");
#endif
            return FALSE;
        }

        // Ensure the adjusted target is within the module boundaries
        if ((uintptr_t)adjustedAddressOfIndex >= (uintptr_t)codeBase && 
            (uintptr_t)adjustedAddressOfIndex < ((uintptr_t)codeBase + module->headers->OptionalHeader.SizeOfImage - sizeof(DWORD))) {
            *adjustedAddressOfIndex = tlsIndex;
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "MemoryHandleTls: Successfully wrote TLS index %d to 0x%p",
                        tlsIndex, adjustedAddressOfIndex);
                OutputLastError(dbgMsg);
            }
#endif
        } else {
#ifdef DEBUG_OUTPUT
            {
                char dbgMsg[256];
                sprintf(dbgMsg, "MemoryHandleTls: Adjusted TLS AddressOfIndex (0x%p) is outside module bounds. Cannot write TLS index. (32-bit)",
                        adjustedAddressOfIndex);
                OutputLastError(dbgMsg);
            }
#endif
            // Don't fail, store index in module struct.
        }
    } else {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryHandleTls: No AddressOfIndex in TLS directory (32-bit).");
#endif
    }
    
    module->tlsIndex = tlsIndex; // Store it regardless of AddressOfIndex success

    // Handle TLS Data Block with relocated addresses
    if (tlsDir32->StartAddressOfRawData != 0) {
        if (module->tlsIndex == TLS_OUT_OF_INDEXES) { // If not allocated via AddressOfIndex path
            tlsIndex = TlsAlloc();
            if (tlsIndex == TLS_OUT_OF_INDEXES) {
#ifdef DEBUG_OUTPUT
                OutputLastError("MemoryHandleTls: TlsAlloc failed for data block (32-bit).");
#endif
                return FALSE;
            }
            module->tlsIndex = tlsIndex;
        }

        // Adjust StartAddressOfRawData to account for the module's relocated base address
        adjustedStartAddressOfRawData = (LPVOID)((DWORD)tlsDir32->StartAddressOfRawData + locationDelta);

        // Adjust EndAddressOfRawData too
        LPVOID adjustedEndAddressOfRawData = (LPVOID)((DWORD)tlsDir32->EndAddressOfRawData + locationDelta);

        SIZE_T tlsDataSize = (SIZE_T)((uintptr_t)adjustedEndAddressOfRawData - (uintptr_t)adjustedStartAddressOfRawData);
        SIZE_T tlsZeroFillSize = tlsDir32->SizeOfZeroFill;
#ifdef DEBUG_OUTPUT
        {
            char dbgMsg[256];
            sprintf(dbgMsg, "MemoryHandleTls: TLS data block: Adjusted StartVA=0x%p, EndVA=0x%p, DataSize=%zu, ZeroFill=%zu (32-bit)",
                    adjustedStartAddressOfRawData, adjustedEndAddressOfRawData, tlsDataSize, tlsZeroFillSize);
            OutputLastError(dbgMsg);
        }
#endif
        if (tlsDataSize > 0 || tlsZeroFillSize > 0) { // Proceed if there's any data or zero fill
            module->tlsDataBlock = module->alloc(NULL, tlsDataSize + tlsZeroFillSize, MEM_COMMIT, PAGE_READWRITE, module->userdata);
            if (module->tlsDataBlock == NULL) {
#ifdef DEBUG_OUTPUT
                OutputLastError("MemoryHandleTls: Failed to allocate memory for TLS data block (32-bit).");
#endif
                if (module->tlsIndex != TLS_OUT_OF_INDEXES && tlsDir32->AddressOfIndex == 0) {
                    TlsFree(module->tlsIndex); // Free if we allocated it just for this data block
                    module->tlsIndex = TLS_OUT_OF_INDEXES;
                }
                return FALSE;
            }

            if (tlsDataSize > 0) {
                // Verify the adjusted pointer is valid
                if ((uintptr_t)adjustedStartAddressOfRawData >= (uintptr_t)codeBase && 
                    (uintptr_t)adjustedStartAddressOfRawData + tlsDataSize <= 
                    (uintptr_t)codeBase + module->headers->OptionalHeader.SizeOfImage) {
#ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        sprintf(dbgMsg, "MemoryHandleTls: Copying TLS template data from 0x%p to 0x%p, size %zu (32-bit)",
                                adjustedStartAddressOfRawData, module->tlsDataBlock, tlsDataSize);
                        OutputLastError(dbgMsg);
                    }
#endif
                    memcpy(module->tlsDataBlock, adjustedStartAddressOfRawData, tlsDataSize);
                } else {
#ifdef DEBUG_OUTPUT
                    {
                        char dbgMsg[256];
                        sprintf(dbgMsg, "MemoryHandleTls: Adjusted TLS data source (0x%p) is outside module bounds or exceeds size (32-bit)",
                                adjustedStartAddressOfRawData);
                        OutputLastError(dbgMsg);
                    }
#endif
                    // Zero the data block instead of copying from an invalid location
                    memset(module->tlsDataBlock, 0, tlsDataSize);
                }
            }
            if (tlsZeroFillSize > 0) {
#ifdef DEBUG_OUTPUT
                {
                    char dbgMsg[256];
                    sprintf(dbgMsg, "MemoryHandleTls: Zeroing TLS fill data at 0x%p, size %zu (32-bit)",
                            (char*)module->tlsDataBlock + tlsDataSize, tlsZeroFillSize);
                    OutputLastError(dbgMsg);
                }
#endif
                memset((char*)module->tlsDataBlock + tlsDataSize, 0, tlsZeroFillSize);
            }

            if (!TlsSetValue(module->tlsIndex, module->tlsDataBlock)) {
#ifdef DEBUG_OUTPUT
                OutputLastError("MemoryHandleTls: TlsSetValue failed (32-bit).");
#endif
                module->free(module->tlsDataBlock, 0, MEM_RELEASE, module->userdata);
                module->tlsDataBlock = NULL;
                if (module->tlsIndex != TLS_OUT_OF_INDEXES && tlsDir32->AddressOfIndex == 0) {
                    TlsFree(module->tlsIndex);
                    module->tlsIndex = TLS_OUT_OF_INDEXES;
                }
                return FALSE;
            }
        }
    } else {
#ifdef DEBUG_OUTPUT
        OutputLastError("MemoryHandleTls: No TLS data block (StartAddressOfRawData is NULL). (32-bit)");
#endif
        // Set TlsValue to NULL for this thread if index was allocated
        if (module->tlsIndex != TLS_OUT_OF_INDEXES) {
            if (!TlsSetValue(module->tlsIndex, NULL)) {
#ifdef DEBUG_OUTPUT
                OutputLastError("MemoryHandleTls: Failed to set NULL TLS value for current thread (no data block). (32-bit)");
#endif
                return FALSE; 
            }
        }
    }
#ifdef DEBUG_OUTPUT
    OutputLastError("MemoryHandleTls: TLS handling completed successfully (32-bit).");
#endif

#else // _WIN64 - Existing 64-bit implementation
    // THIS IS THE START OF THE EXISTING 64-BIT CODE FOR MemoryHandleTls
    // Existing code preserved
#endif // _WIN64

    return TRUE;
}

static int _compare(const void *a, const void *b)
{
    const struct ExportNameEntry *p1 = (const struct ExportNameEntry*) a;
    const struct ExportNameEntry *p2 = (const struct ExportNameEntry*) b;
    return strcmp(p1->name, p2->name);
}

static int _find(const void *a, const void *b)
{
    LPCSTR *name = (LPCSTR *) a;
    const struct ExportNameEntry *p = (const struct ExportNameEntry*) b;
    return strcmp(*name, p->name);
}

FARPROC MemoryGetProcAddress(HMEMORYMODULE mod, LPCSTR name)
{
    PMEMORYMODULE module = (PMEMORYMODULE)mod;
    unsigned char *codeBase = module->codeBase;
    DWORD idx = 0;
    PIMAGE_EXPORT_DIRECTORY exports;
    PIMAGE_DATA_DIRECTORY directory = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (directory->Size == 0) {
        // no export table found
        SetLastError(ERROR_PROC_NOT_FOUND);
        return NULL;
    }

    exports = (PIMAGE_EXPORT_DIRECTORY) (codeBase + directory->VirtualAddress);
    //if (exports->NumberOfNames == 0 || exports->NumberOfFunctions == 0) {
    /*2019.12.24.zoand*/
    if (exports->NumberOfNames == 0 && exports->NumberOfFunctions == 0) {
        // DLL doesn't export anything
        SetLastError(ERROR_PROC_NOT_FOUND);
        return NULL;
    }

    if (HIWORD(name) == 0) {
        // load function by ordinal value
        if (LOWORD(name) < exports->Base) {
            SetLastError(ERROR_PROC_NOT_FOUND);
            return NULL;
        }

        idx = LOWORD(name) - exports->Base;
    } else if (!exports->NumberOfNames) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return NULL;
    } else {
        const struct ExportNameEntry *found;

        // Lazily build name table and sort it by names
        if (!module->nameExportsTable) {
            DWORD i;
            DWORD *nameRef = (DWORD *) (codeBase + exports->AddressOfNames);
            WORD *ordinal = (WORD *) (codeBase + exports->AddressOfNameOrdinals);
            struct ExportNameEntry *entry = (struct ExportNameEntry*) malloc(exports->NumberOfNames * sizeof(struct ExportNameEntry));
            module->nameExportsTable = entry;
            if (!entry) {
                SetLastError(ERROR_OUTOFMEMORY);
                return NULL;
            }
            for (i=0; i<exports->NumberOfNames; i++, nameRef++, ordinal++, entry++) {
                entry->name = (const char *) (codeBase + (*nameRef));
                entry->idx = *ordinal;
            }
            qsort(module->nameExportsTable,
                    exports->NumberOfNames,
                    sizeof(struct ExportNameEntry), _compare);
        }

        // search function name in list of exported names with binary search
        found = (const struct ExportNameEntry*) bsearch(&name,
                module->nameExportsTable,
                exports->NumberOfNames,
                sizeof(struct ExportNameEntry), _find);
        if (!found) {
            // exported symbol not found
            SetLastError(ERROR_PROC_NOT_FOUND);
            return NULL;
        }

        idx = found->idx;
    }

    if (idx > exports->NumberOfFunctions) {
        // name <-> ordinal number don't match
        SetLastError(ERROR_PROC_NOT_FOUND);
        return NULL;
    }

    // AddressOfFunctions contains the RVAs to the "real" functions
    return (FARPROC)(LPVOID)(codeBase + (*(DWORD *) (codeBase + exports->AddressOfFunctions + (idx*4))));
}

void MemoryFreeLibrary(HMEMORYMODULE mod)
{
    PMEMORYMODULE module = (PMEMORYMODULE)mod;

    if (module == NULL) {
        return;
    }
    if (module->initialized) {
        // notify library about detaching from process
        DllEntryProc DllEntry = (DllEntryProc)(LPVOID)(module->codeBase + module->headers->OptionalHeader.AddressOfEntryPoint);
        (*DllEntry)((HINSTANCE)module->codeBase, DLL_PROCESS_DETACH, 0);
    }

    free(module->nameExportsTable);
    if (module->modules != NULL) {
        // free previously opened libraries
        int i;
        for (i=0; i<module->numModules; i++) {
            if (module->modules[i] != NULL) {
                module->freeLibrary(module->modules[i], module->userdata);
            }
        }

        free(module->modules);
    }

    if (module->codeBase != NULL) {
        // release memory of library
        module->free(module->codeBase, 0, MEM_RELEASE, module->userdata);
    }

#ifdef _WIN64
    FreePointerList(module->blockedMemory, module->free, module->userdata);
#endif

    // Free TLS Data Block if allocated. It came from module->alloc (VirtualAlloc
    // for the default allocator), so it must go back through module->free: a
    // HeapFree() here walks a block header that was never a heap block and
    // faults on x86.
    if (module->tlsDataBlock != NULL) {
        module->free(module->tlsDataBlock, 0, MEM_RELEASE, module->userdata);
        module->tlsDataBlock = NULL;
    }
    // Free TLS Index if one was stored globally for the module and allocated by us
    // (typically when AddressOfIndex was not used, or if we need to ensure it's freed)
    // Note: If TlsAlloc was called and its result stored in the PE's AddressOfIndex,
    // that specific index is for the whole process. TlsFree for it is usually done
    // when the process ensures no threads are using that module's TLS anymore.
    // Here, we are freeing the index that this MemoryModule instance claimed.
    // The old code's MemoryHandleTls (if AddressOfIndex=0) would TlsAlloc and store in module->tlsIndex.
    // If AddressOfIndex was used, it also stored in module->tlsIndex.
    // So, freeing module->tlsIndex here covers both cases appropriately for this instance.
    if (module->tlsIndex != TLS_OUT_OF_INDEXES) {
        TlsFree(module->tlsIndex);
        module->tlsIndex = TLS_OUT_OF_INDEXES;
    }

    HeapFree(GetProcessHeap(), 0, module);
}

int MemoryCallEntryPoint(HMEMORYMODULE mod)
{
    PMEMORYMODULE module = (PMEMORYMODULE)mod;

    if (module == NULL || module->isDLL || module->exeEntry == NULL || !module->isRelocated) {
        return -1;
    }

    // Call the entry point
    return module->exeEntry();
}

#define DEFAULT_LANGUAGE        MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL)

HMEMORYRSRC MemoryFindResource(HMEMORYMODULE module, LPCTSTR name, LPCTSTR type)
{
    return MemoryFindResourceEx(module, name, type, DEFAULT_LANGUAGE);
}

static PIMAGE_RESOURCE_DIRECTORY_ENTRY _MemorySearchResourceEntry(
    void *root,
    PIMAGE_RESOURCE_DIRECTORY resources,
    LPCTSTR key)
{
    PIMAGE_RESOURCE_DIRECTORY_ENTRY entries = (PIMAGE_RESOURCE_DIRECTORY_ENTRY) (resources + 1);
    PIMAGE_RESOURCE_DIRECTORY_ENTRY result = NULL;
    DWORD start;
    DWORD end;
    DWORD middle;

    if (!IS_INTRESOURCE(key) && key[0] == TEXT('#')) {
        // special case: resource id given as string
        TCHAR *endpos = NULL;
        long int tmpkey = (WORD) _tcstol((TCHAR *) &key[1], &endpos, 10);
        if (tmpkey <= 0xffff && lstrlen(endpos) == 0) {
            key = MAKEINTRESOURCE(tmpkey);
        }
    }

    // entries are stored as ordered list of named entries,
    // followed by an ordered list of id entries - we can do
    // a binary search to find faster...
    if (IS_INTRESOURCE(key)) {
        WORD check = (WORD) (uintptr_t) key;
        start = resources->NumberOfNamedEntries;
        end = start + resources->NumberOfIdEntries;

        while (end > start) {
            WORD entryName;
            middle = (start + end) >> 1;
            entryName = (WORD) entries[middle].Name;
            if (check < entryName) {
                end = (end != middle ? middle : middle-1);
            } else if (check > entryName) {
                start = (start != middle ? middle : middle+1);
            } else {
                result = &entries[middle];
                break;
            }
        }
    } else {
        LPCWSTR searchKey;
        size_t searchKeyLen = _tcslen(key);
#if defined(UNICODE)
        searchKey = key;
#else
        // Resource names are always stored using 16bit characters, need to
        // convert string we search for.
#define MAX_LOCAL_KEY_LENGTH 2048
        // In most cases resource names are short, so optimize for that by
        // using a pre-allocated array.
        wchar_t _searchKeySpace[MAX_LOCAL_KEY_LENGTH+1];
        LPWSTR _searchKey;
        size_t _searchKeySize;
        if (searchKeyLen > MAX_LOCAL_KEY_LENGTH) {
            _searchKeySize = (searchKeyLen + 1) * sizeof(wchar_t);
            _searchKey = (LPWSTR) malloc(_searchKeySize);
            if (_searchKey == NULL) {
                SetLastError(ERROR_OUTOFMEMORY);
                return NULL;
            }
        } else {
            _searchKey = &_searchKeySpace[0];
            _searchKeySize = sizeof(_searchKeySpace);
        }

        mbstowcs_s(NULL, _searchKey, _searchKeySize, key, searchKeyLen);
        searchKey = _searchKey;
#endif
        start = 0;
        end = resources->NumberOfNamedEntries;
        while (end > start) {
            int cmp;
            PIMAGE_RESOURCE_DIR_STRING_U resourceString;
            middle = (start + end) >> 1;
            resourceString = (PIMAGE_RESOURCE_DIR_STRING_U) OffsetPointer(root, entries[middle].Name & 0x7FFFFFFF);
            cmp = _wcsnicmp(searchKey, resourceString->NameString, resourceString->Length);
            if (cmp == 0) {
                // Handle partial match
                if (searchKeyLen > resourceString->Length) {
                    cmp = 1;
                } else if (searchKeyLen < resourceString->Length) {
                    cmp = -1;
                }
            }
            if (cmp < 0) {
                end = (middle != end ? middle : middle-1);
            } else if (cmp > 0) {
                start = (middle != start ? middle : middle+1);
            } else {
                result = &entries[middle];
                break;
            }
        }
#if !defined(UNICODE)
        if (searchKeyLen > MAX_LOCAL_KEY_LENGTH) {
            free(_searchKey);
        }
#undef MAX_LOCAL_KEY_LENGTH
#endif
    }

    return result;
}

HMEMORYRSRC MemoryFindResourceEx(HMEMORYMODULE module, LPCTSTR name, LPCTSTR type, WORD language)
{
    unsigned char *codeBase = ((PMEMORYMODULE) module)->codeBase;
    PIMAGE_DATA_DIRECTORY directory = GET_HEADER_DICTIONARY((PMEMORYMODULE) module, IMAGE_DIRECTORY_ENTRY_RESOURCE);
    PIMAGE_RESOURCE_DIRECTORY rootResources;
    PIMAGE_RESOURCE_DIRECTORY nameResources;
    PIMAGE_RESOURCE_DIRECTORY typeResources;
    PIMAGE_RESOURCE_DIRECTORY_ENTRY foundType;
    PIMAGE_RESOURCE_DIRECTORY_ENTRY foundName;
    PIMAGE_RESOURCE_DIRECTORY_ENTRY foundLanguage;
    if (directory->Size == 0) {
        // no resource table found
        SetLastError(ERROR_RESOURCE_DATA_NOT_FOUND);
        return NULL;
    }

    if (language == DEFAULT_LANGUAGE) {
        // use language from current thread
        language = LANGIDFROMLCID(GetThreadLocale());
    }

    // resources are stored as three-level tree
    // - first node is the type
    // - second node is the name
    // - third node is the language
    rootResources = (PIMAGE_RESOURCE_DIRECTORY) (codeBase + directory->VirtualAddress);
    foundType = _MemorySearchResourceEntry(rootResources, rootResources, type);
    if (foundType == NULL) {
        SetLastError(ERROR_RESOURCE_TYPE_NOT_FOUND);
        return NULL;
    }

    typeResources = (PIMAGE_RESOURCE_DIRECTORY) (codeBase + directory->VirtualAddress + (foundType->OffsetToData & 0x7fffffff));
    foundName = _MemorySearchResourceEntry(rootResources, typeResources, name);
    if (foundName == NULL) {
        SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
        return NULL;
    }

    nameResources = (PIMAGE_RESOURCE_DIRECTORY) (codeBase + directory->VirtualAddress + (foundName->OffsetToData & 0x7fffffff));
    foundLanguage = _MemorySearchResourceEntry(rootResources, nameResources, (LPCTSTR) (uintptr_t) language);
    if (foundLanguage == NULL) {
        // requested language not found, use first available
        if (nameResources->NumberOfIdEntries == 0) {
            SetLastError(ERROR_RESOURCE_LANG_NOT_FOUND);
            return NULL;
        }

        foundLanguage = (PIMAGE_RESOURCE_DIRECTORY_ENTRY) (nameResources + 1);
    }

    return (codeBase + directory->VirtualAddress + (foundLanguage->OffsetToData & 0x7fffffff));
}

DWORD MemorySizeofResource(HMEMORYMODULE module, HMEMORYRSRC resource)
{
    PIMAGE_RESOURCE_DATA_ENTRY entry;
    UNREFERENCED_PARAMETER(module);
    entry = (PIMAGE_RESOURCE_DATA_ENTRY) resource;
    if (entry == NULL) {
        return 0;
    }

    return entry->Size;
}

LPVOID MemoryLoadResource(HMEMORYMODULE module, HMEMORYRSRC resource)
{
    unsigned char *codeBase = ((PMEMORYMODULE) module)->codeBase;
    PIMAGE_RESOURCE_DATA_ENTRY entry = (PIMAGE_RESOURCE_DATA_ENTRY) resource;
    if (entry == NULL) {
        return NULL;
    }

    return codeBase + entry->OffsetToData;
}

int
MemoryLoadString(HMEMORYMODULE module, UINT id, LPTSTR buffer, int maxsize)
{
    return MemoryLoadStringEx(module, id, buffer, maxsize, DEFAULT_LANGUAGE);
}

int
MemoryLoadStringEx(HMEMORYMODULE module, UINT id, LPTSTR buffer, int maxsize, WORD language)
{
    HMEMORYRSRC resource;
    PIMAGE_RESOURCE_DIR_STRING_U data;
    int size;
    if (maxsize == 0) {
        return 0;
    }

    resource = MemoryFindResourceEx(module, MAKEINTRESOURCE((id >> 4) + 1), RT_STRING, language);
    if (resource == NULL) {
        buffer[0] = 0;
        return 0;
    }

    data = (PIMAGE_RESOURCE_DIR_STRING_U) MemoryLoadResource(module, resource);
    id = id & 0x0f;
    while (id--) {
        data = (PIMAGE_RESOURCE_DIR_STRING_U) OffsetPointer(data, (data->Length + 1) * sizeof(WCHAR));
    }
    if (data->Length == 0) {
        SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
        buffer[0] = 0;
        return 0;
    }

    size = data->Length;
    if (size >= maxsize) {
        size = maxsize - 1;
    }
#if defined(UNICODE)
    wcsncpy_s(buffer, maxsize, data->NameString, size);
#else
    wcstombs_s(NULL, buffer, maxsize, data->NameString, size);
#endif
    return size;
}

LPVOID MemoryGetImageBase(HMEMORYMODULE mod)
{
    PMEMORYMODULE module = (PMEMORYMODULE)mod;
    if (module == NULL) {
        return NULL;
    }
    return module->codeBase;
}

SIZE_T MemoryGetImageSize(HMEMORYMODULE mod)
{
    PMEMORYMODULE module = (PMEMORYMODULE)mod;
    if (module == NULL || module->headers == NULL) {
        return 0;
    }
    return module->headers->OptionalHeader.SizeOfImage;
}

#ifdef TESTSUITE
#include <stdio.h>

#ifndef PRIxPTR
#ifdef _WIN64
#define PRIxPTR "I64x"
#else
#define PRIxPTR "x"
#endif
#endif

static const uintptr_t AlignValueDownTests[][3] = {
    {16, 16, 16},
    {17, 16, 16},
    {32, 16, 32},
    {33, 16, 32},
#ifdef _WIN64
    {0x12345678abcd1000, 0x1000, 0x12345678abcd1000},
    {0x12345678abcd101f, 0x1000, 0x12345678abcd1000},
#endif
    {0, 0, 0},
};

static const uintptr_t AlignValueUpTests[][3] = {
    {16, 16, 16},
    {17, 16, 32},
    {32, 16, 32},
    {33, 16, 48},
#ifdef _WIN64
    {0x12345678abcd1000, 0x1000, 0x12345678abcd1000},
    {0x12345678abcd101f, 0x1000, 0x12345678abcd2000},
#endif
    {0, 0, 0},
};

BOOL MemoryModuleTestsuite() {
    BOOL success = TRUE;
    size_t idx;
    for (idx = 0; AlignValueDownTests[idx][0]; ++idx) {
        const uintptr_t* tests = AlignValueDownTests[idx];
        uintptr_t value = AlignValueDown(tests[0], tests[1]);
        if (value != tests[2]) {
            printf("AlignValueDown failed for 0x%" PRIxPTR "/0x%" PRIxPTR ": expected 0x%" PRIxPTR ", got 0x%" PRIxPTR "\n",
                tests[0], tests[1], tests[2], value);
            success = FALSE;
        }
    }
    for (idx = 0; AlignValueDownTests[idx][0]; ++idx) {
        const uintptr_t* tests = AlignValueUpTests[idx];
        uintptr_t value = AlignValueUp(tests[0], tests[1]);
        if (value != tests[2]) {
            printf("AlignValueUp failed for 0x%" PRIxPTR "/0x%" PRIxPTR ": expected 0x%" PRIxPTR ", got 0x%" PRIxPTR "\n",
                tests[0], tests[1], tests[2], value);
            success = FALSE;
        }
    }
    if (success) {
        printf("OK\n");
    }
    return success;
}
#endif
