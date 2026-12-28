/*
 * Setupapi string table functions
 *
 * Copyright 2005 Eric Kohl
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* INCLUDES ******************************************************************/

#include "setupapi_private.h"

/* TYPES *********************************************************************/

#if !NT_API

#define TABLE_DEFAULT_SIZE 256

typedef struct _TABLE_SLOT
{
    LPWSTR pString;
    LPVOID pData;
    DWORD dwSize;
} TABLE_SLOT, *PTABLE_SLOT;

typedef struct _STRING_TABLE
{
    PTABLE_SLOT pSlots;
    DWORD dwUsedSlots;
    DWORD dwMaxSlots;
    DWORD dwMaxDataSize;
} STRING_TABLE, *PSTRING_TABLE;

#else
#endif

/* FUNCTIONS *****************************************************************/

/**************************************************************************
 * pSetupStringTableInitialize [SETUPAPI.@]
 *
 * Creates a new string table and initializes it.
 *
 * PARAMS
 *     None
 *
 * RETURNS
 *     Success: Handle to the string table
 *     Failure: NULL
 */
PVOID WINAPI
pSetupStringTableInitialize(VOID)
#if !NT_API
{
    PSTRING_TABLE pStringTable;

    TRACE("\n");

    pStringTable = MyMalloc(sizeof(STRING_TABLE));
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return NULL;
    }

    memset(pStringTable, 0, sizeof(STRING_TABLE));

    pStringTable->pSlots = MyMalloc(sizeof(TABLE_SLOT) * TABLE_DEFAULT_SIZE);
    if (pStringTable->pSlots == NULL)
    {
        MyFree(pStringTable);
        return NULL;
    }

    memset(pStringTable->pSlots, 0, sizeof(TABLE_SLOT) * TABLE_DEFAULT_SIZE);

    pStringTable->dwUsedSlots = 0;
    pStringTable->dwMaxSlots = TABLE_DEFAULT_SIZE;
    pStringTable->dwMaxDataSize = 0;

    TRACE("Done\n");

    return (HSTRING_TABLE)pStringTable;
}
#else
{
    PSTRING_TABLE StringTable;

    StringTable = _pSpUtilsStringTableInitialize(0);
    if (!StringTable)
    {
        ERR("pSetupStringTableInitialize: StringTable is NULL\n");
        return NULL;
    }

    if (!InitPrivateResource(&StringTable->PrivateResource))
    {
        ERR("pSetupStringTableInitialize: InitPrivateResource() failed\n");
        _pSpUtilsStringTableDestroy(StringTable);
        return NULL;
    }

    return StringTable;
}
#endif

/**************************************************************************
 * pSetupStringTableInitializeEx [SETUPAPI.@]
 *
 * Creates a new string table and initializes it.
 *
 * PARAMS
 *     dwMaxExtraDataSize [I] Maximum extra data size
 *     dwReserved         [I] Unused
 *
 * RETURNS
 *     Success: Handle to the string table
 *     Failure: NULL
 */
PVOID WINAPI
pSetupStringTableInitializeEx(DWORD dwMaxExtraDataSize,
                              DWORD dwReserved)
#if !NT_API
{
    PSTRING_TABLE pStringTable;

    TRACE("\n");

    pStringTable = MyMalloc(sizeof(STRING_TABLE));
    if (pStringTable == NULL) return NULL;

    memset(pStringTable, 0, sizeof(STRING_TABLE));

    pStringTable->pSlots = MyMalloc(sizeof(TABLE_SLOT) * TABLE_DEFAULT_SIZE);
    if (pStringTable->pSlots == NULL)
    {
        MyFree(pStringTable);
        return NULL;
    }

    memset(pStringTable->pSlots, 0, sizeof(TABLE_SLOT) * TABLE_DEFAULT_SIZE);

    pStringTable->dwUsedSlots = 0;
    pStringTable->dwMaxSlots = TABLE_DEFAULT_SIZE;
    pStringTable->dwMaxDataSize = dwMaxExtraDataSize;

    TRACE("Done\n");

    return (HSTRING_TABLE)pStringTable;
}
#else
{
    PSTRING_TABLE StringTable;

    if (dwReserved)
    {
        ERR("pSetupStringTableInitializeEx: dwReserved not 0\n");
        return NULL;
    }

    StringTable = _pSpUtilsStringTableInitialize(dwMaxExtraDataSize);
    if (!StringTable)
    {
        ERR("pSetupStringTableInitializeEx: StringTable is NULL\n");
        return NULL;
    }

    if (!InitPrivateResource(&StringTable->PrivateResource))
    {
        ERR("pSetupStringTableInitializeEx: InitPrivateResource() failed\n");
        _pSpUtilsStringTableDestroy(StringTable);
        return NULL;
    }

    return StringTable;
}
#endif

/**************************************************************************
 * pSetupStringTableDestroy [SETUPAPI.@]
 *
 * Destroys a string table.
 *
 * PARAMS
 *     hStringTable [I] Handle to the string table to be destroyed
 *
 * RETURNS
 *     None
 */
VOID WINAPI
pSetupStringTableDestroy(HSTRING_TABLE hStringTable)
#if !NT_API
{    PSTRING_TABLE pStringTable;
    DWORD i;

    TRACE("%p\n", hStringTable);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
        return;

    if (pStringTable->pSlots != NULL)
    {
        for (i = 0; i < pStringTable->dwMaxSlots; i++)
        {
            MyFree(pStringTable->pSlots[i].pString);
            pStringTable->pSlots[i].pString = NULL;

            MyFree(pStringTable->pSlots[i].pData);
            pStringTable->pSlots[i].pData = NULL;
            pStringTable->pSlots[i].dwSize = 0;
        }

        MyFree(pStringTable->pSlots);
    }

    MyFree(pStringTable);
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
}
#endif

/**************************************************************************
 * pSetupStringTableAddString [SETUPAPI.@]
 *
 * Adds a new string to the string table.
 *
 * PARAMS
 *     hStringTable [I] Handle to the string table
 *     lpString     [I] String to be added to the string table
 *     dwFlags      [I] Flags
 *                        1: case sensitive compare
 *
 * RETURNS
 *     Success: String ID
 *     Failure: -1
 *
 * NOTES
 *     If the given string already exists in the string table it will not
 *     be added again. The ID of the existing string will be returned in
 *     this case.
 */
DWORD WINAPI
pSetupStringTableAddString(HSTRING_TABLE hStringTable,
                           LPWSTR lpString,
                           DWORD dwFlags)
#if !NT_API
{    PSTRING_TABLE pStringTable;
    DWORD i;

    TRACE("%p %s %x\n", hStringTable, debugstr_w(lpString), dwFlags);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return (DWORD)-1;
    }

    /* Search for existing string in the string table */
    for (i = 0; i < pStringTable->dwMaxSlots; i++)
    {
        if (pStringTable->pSlots[i].pString != NULL)
        {
            if (dwFlags & 1)
            {
                if (!lstrcmpW(pStringTable->pSlots[i].pString, lpString))
                {
                    return i + 1;
                }
            }
            else
            {
                if (!lstrcmpiW(pStringTable->pSlots[i].pString, lpString))
                {
                    return i + 1;
                }
            }
        }
    }

    /* Check for filled slot table */
    if (pStringTable->dwUsedSlots == pStringTable->dwMaxSlots)
    {
        PTABLE_SLOT pNewSlots;
        DWORD dwNewMaxSlots;

        /* FIXME: not thread safe */
        dwNewMaxSlots = pStringTable->dwMaxSlots * 2;
        pNewSlots = MyMalloc(sizeof(TABLE_SLOT) * dwNewMaxSlots);
        if (pNewSlots == NULL)
            return (DWORD)-1;
        memset(&pNewSlots[pStringTable->dwMaxSlots], 0, sizeof(TABLE_SLOT) * (dwNewMaxSlots - pStringTable->dwMaxSlots));
        memcpy(pNewSlots, pStringTable->pSlots, sizeof(TABLE_SLOT) * pStringTable->dwMaxSlots);
        pNewSlots = InterlockedExchangePointer((PVOID*)&pStringTable->pSlots, pNewSlots);
        MyFree(pNewSlots);
        pStringTable->dwMaxSlots = dwNewMaxSlots;

        return pSetupStringTableAddString(hStringTable, lpString, dwFlags);
    }

    /* Search for an empty slot */
    for (i = 0; i < pStringTable->dwMaxSlots; i++)
    {
        if (pStringTable->pSlots[i].pString == NULL)
        {
            pStringTable->pSlots[i].pString = MyMalloc((lstrlenW(lpString) + 1) * sizeof(WCHAR));
            if (pStringTable->pSlots[i].pString == NULL)
            {
                TRACE("Couldn't allocate memory for a new string!\n");
                return (DWORD)-1;
            }

            lstrcpyW(pStringTable->pSlots[i].pString, lpString);

            pStringTable->dwUsedSlots++;

            return i + 1;
        }
    }

    TRACE("Couldn't find an empty slot!\n");

    return (DWORD)-1;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableAddStringEx [SETUPAPI.@]
 *
 * Adds a new string plus extra data to the string table.
 *
 * PARAMS
 *     hStringTable    [I] Handle to the string table
 *     lpString        [I] String to be added to the string table
 *     dwFlags         [I] Flags
 *                           1: case sensitive compare
 *     lpExtraData     [I] Pointer to the extra data
 *     dwExtraDataSize [I] Size of the extra data
 *
 * RETURNS
 *     Success: String ID
 *     Failure: -1
 *
 * NOTES
 *     If the given string already exists in the string table it will not
 *     be added again. The ID of the existing string will be returned in
 *     this case.
 */
DWORD WINAPI
pSetupStringTableAddStringEx(HSTRING_TABLE hStringTable,
                             LPWSTR lpString,
                             DWORD dwFlags,
                             LPVOID lpExtraData,
                             DWORD dwExtraDataSize)
#if !NT_API
{    PSTRING_TABLE pStringTable;
    DWORD i;

    TRACE("%p %s %lx\n", (PVOID)hStringTable, debugstr_w(lpString), dwFlags);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return (DWORD)-1;
    }

    /* Search for existing string in the string table */
    for (i = 0; i < pStringTable->dwMaxSlots; i++)
    {
        if (pStringTable->pSlots[i].pString != NULL)
        {
            if (dwFlags & 1)
            {
                if (!lstrcmpW(pStringTable->pSlots[i].pString, lpString))
                {
                    return i + 1;
                }
            }
            else
            {
                if (!lstrcmpiW(pStringTable->pSlots[i].pString, lpString))
                {
                    return i + 1;
                }
            }
        }
    }

    /* Check for filled slot table */
    if (pStringTable->dwUsedSlots == pStringTable->dwMaxSlots)
    {
        FIXME("Resize the string table!\n");
        return (DWORD)-1;
    }

    /* Search for an empty slot */
    for (i = 0; i < pStringTable->dwMaxSlots; i++)
    {
        if (pStringTable->pSlots[i].pString == NULL)
        {
            pStringTable->pSlots[i].pString = MyMalloc((lstrlenW(lpString) + 1) * sizeof(WCHAR));
            if (pStringTable->pSlots[i].pString == NULL)
            {
                TRACE("Couldn't allocate memory for a new string!\n");
                return (DWORD)-1;
            }

            lstrcpyW(pStringTable->pSlots[i].pString, lpString);

            pStringTable->pSlots[i].pData = MyMalloc(dwExtraDataSize);
            if (pStringTable->pSlots[i].pData == NULL)
            {
                TRACE("Couldn't allocate memory for a new extra data!\n");
                MyFree(pStringTable->pSlots[i].pString);
                pStringTable->pSlots[i].pString = NULL;
                return (DWORD)-1;
            }

            memcpy(pStringTable->pSlots[i].pData,
                   lpExtraData,
                   dwExtraDataSize);
            pStringTable->pSlots[i].dwSize = dwExtraDataSize;

            pStringTable->dwUsedSlots++;

            return i + 1;
        }
    }

    TRACE("Couldn't find an empty slot!\n");

    return (DWORD)-1;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableDuplicate [SETUPAPI.@]
 *
 * Duplicates a given string table.
 *
 * PARAMS
 *     hStringTable [I] Handle to the string table
 *
 * RETURNS
 *     Success: Handle to the duplicated string table
 *     Failure: NULL
 *
 */
HSTRING_TABLE WINAPI
pSetupStringTableDuplicate(HSTRING_TABLE hStringTable)
#if !NT_API
{    PSTRING_TABLE pSourceTable;
    PSTRING_TABLE pDestinationTable;
    DWORD i;
    DWORD length;

    TRACE("%p\n", hStringTable);

    pSourceTable = (PSTRING_TABLE)hStringTable;
    if (pSourceTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return (HSTRING_TABLE)NULL;
    }

    pDestinationTable = MyMalloc(sizeof(STRING_TABLE));
    if (pDestinationTable == NULL)
    {
        ERR("Could not allocate a new string table!\n");
        return (HSTRING_TABLE)NULL;
    }

    memset(pDestinationTable, 0, sizeof(STRING_TABLE));

    pDestinationTable->pSlots = MyMalloc(sizeof(TABLE_SLOT) * pSourceTable->dwMaxSlots);
    if (pDestinationTable->pSlots == NULL)
    {
        MyFree(pDestinationTable);
        return (HSTRING_TABLE)NULL;
    }

    memset(pDestinationTable->pSlots, 0, sizeof(TABLE_SLOT) * pSourceTable->dwMaxSlots);

    pDestinationTable->dwUsedSlots = 0;
    pDestinationTable->dwMaxSlots = pSourceTable->dwMaxSlots;

    for (i = 0; i < pSourceTable->dwMaxSlots; i++)
    {
        if (pSourceTable->pSlots[i].pString != NULL)
        {
            length = (lstrlenW(pSourceTable->pSlots[i].pString) + 1) * sizeof(WCHAR);
            pDestinationTable->pSlots[i].pString = MyMalloc(length);
            if (pDestinationTable->pSlots[i].pString != NULL)
            {
                memcpy(pDestinationTable->pSlots[i].pString,
                       pSourceTable->pSlots[i].pString,
                       length);
                pDestinationTable->dwUsedSlots++;
            }

            if (pSourceTable->pSlots[i].pData != NULL)
            {
                length = pSourceTable->pSlots[i].dwSize;
                pDestinationTable->pSlots[i].pData = MyMalloc(length);
                if (pDestinationTable->pSlots[i].pData)
                {
                    memcpy(pDestinationTable->pSlots[i].pData,
                           pSourceTable->pSlots[i].pData,
                           length);
                    pDestinationTable->pSlots[i].dwSize = length;
                }
            }
        }
    }

    return (HSTRING_TABLE)pDestinationTable;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableGetExtraData [SETUPAPI.@]
 *
 * Retrieves extra data from a given string table entry.
 *
 * PARAMS
 *     hStringTable    [I] Handle to the string table
 *     dwId            [I] String ID
 *     lpExtraData     [I] Pointer a buffer that receives the extra data
 *     dwExtraDataSize [I] Size of the buffer
 *
 * RETURNS
 *     Success: TRUE
 *     Failure: FALSE
 */
BOOL WINAPI
pSetupStringTableGetExtraData(HSTRING_TABLE hStringTable,
                              DWORD dwId,
                              LPVOID lpExtraData,
                              DWORD dwExtraDataSize)
#if !NT_API
{    PSTRING_TABLE pStringTable;

    TRACE("%p %x %p %u\n",
          hStringTable, dwId, lpExtraData, dwExtraDataSize);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return FALSE;
    }

    if (dwId == 0 || dwId > pStringTable->dwMaxSlots)
    {
        ERR("Invalid Slot id!\n");
        return FALSE;
    }

    if (pStringTable->pSlots[dwId - 1].dwSize < dwExtraDataSize)
    {
        ERR("Data size is too large!\n");
        return FALSE;
    }

    memcpy(lpExtraData,
           pStringTable->pSlots[dwId - 1].pData,
           dwExtraDataSize);

    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableLookUpString [SETUPAPI.@]
 *
 * Searches a string table for a given string.
 *
 * PARAMS
 *     hStringTable [I] Handle to the string table
 *     lpString     [I] String to be searched for
 *     dwFlags      [I] Flags
 *                        1: case sensitive compare
 *
 * RETURNS
 *     Success: String ID
 *     Failure: -1
 */
DWORD WINAPI
pSetupStringTableLookUpString(HSTRING_TABLE hStringTable,
                              LPWSTR lpString,
                              DWORD dwFlags)
#if !NT_API
{    PSTRING_TABLE pStringTable;
    DWORD i;

    TRACE("%p %s %x\n", hStringTable, debugstr_w(lpString), dwFlags);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return (DWORD)-1;
    }

    /* Search for existing string in the string table */
    for (i = 0; i < pStringTable->dwMaxSlots; i++)
    {
        if (pStringTable->pSlots[i].pString != NULL)
        {
            if (dwFlags & 1)
            {
                if (!lstrcmpW(pStringTable->pSlots[i].pString, lpString))
                    return i + 1;
            }
            else
            {
                if (!lstrcmpiW(pStringTable->pSlots[i].pString, lpString))
                    return i + 1;
            }
        }
    }

    return (DWORD)-1;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableLookUpStringEx [SETUPAPI.@]
 *
 * Searches a string table and extra data for a given string.
 *
 * PARAMS
 *     hStringTable [I] Handle to the string table
 *     lpString     [I] String to be searched for
 *     dwFlags      [I] Flags
 *                        1: case sensitive compare
 *     lpExtraData  [O] Pointer to the buffer that receives the extra data
 *     lpReserved   [I/O] Unused
 *
 * RETURNS
 *     Success: String ID
 *     Failure: -1
 */
DWORD WINAPI
pSetupStringTableLookUpStringEx(HSTRING_TABLE hStringTable,
                                LPWSTR lpString,
                                DWORD dwFlags,
                                LPVOID lpExtraData,
                                DWORD dwReserved)
#if !NT_API
{    PSTRING_TABLE pStringTable;
    DWORD i;

    TRACE("%p %s %x %p, %x\n", hStringTable, debugstr_w(lpString), dwFlags,
          lpExtraData, dwReserved);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return ~0u;
    }

    /* Search for existing string in the string table */
    for (i = 0; i < pStringTable->dwMaxSlots; i++)
    {
        if (pStringTable->pSlots[i].pString != NULL)
        {
            if (dwFlags & 1)
            {
                if (!lstrcmpW(pStringTable->pSlots[i].pString, lpString))
                {
                    if (lpExtraData)
                        memcpy(lpExtraData, pStringTable->pSlots[i].pData, dwReserved);
                    return i + 1;
                }
            }
            else
            {
                if (!lstrcmpiW(pStringTable->pSlots[i].pString, lpString))
                {
                    if (lpExtraData)
                        memcpy(lpExtraData, pStringTable->pSlots[i].pData, dwReserved);
                    return i + 1;
                }
            }
        }
    }
    return ~0u;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableSetExtraData [SETUPAPI.@]
 *
 * Sets extra data for a given string table entry.
 *
 * PARAMS
 *     hStringTable    [I] Handle to the string table
 *     dwId            [I] String ID
 *     lpExtraData     [I] Pointer to the extra data
 *     dwExtraDataSize [I] Size of the extra data
 *
 * RETURNS
 *     Success: TRUE
 *     Failure: FALSE
 */
BOOL WINAPI
pSetupStringTableSetExtraData(HSTRING_TABLE hStringTable,
                              DWORD dwId,
                              LPVOID lpExtraData,
                              DWORD dwExtraDataSize)
#if !NT_API
{    PSTRING_TABLE pStringTable;

    TRACE("%p %x %p %u\n",
          hStringTable, dwId, lpExtraData, dwExtraDataSize);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return FALSE;
    }

    if (dwId == 0 || dwId > pStringTable->dwMaxSlots)
    {
        ERR("Invalid Slot id!\n");
        return FALSE;
    }

    if (pStringTable->dwMaxDataSize < dwExtraDataSize)
    {
        ERR("Data size is too large!\n");
        return FALSE;
    }

    pStringTable->pSlots[dwId - 1].pData = MyMalloc(dwExtraDataSize);
    if (pStringTable->pSlots[dwId - 1].pData == NULL)
    {
        ERR("\n");
        return FALSE;
    }

    memcpy(pStringTable->pSlots[dwId - 1].pData,
           lpExtraData,
           dwExtraDataSize);
    pStringTable->pSlots[dwId - 1].dwSize = dwExtraDataSize;

    return TRUE;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableStringFromId [SETUPAPI.@]
 *
 * Returns a pointer to a string for the given string ID.
 *
 * PARAMS
 *     hStringTable [I] Handle to the string table.
 *     dwId         [I] String ID
 *
 * RETURNS
 *     Success: Pointer to the string
 *     Failure: NULL
 */
LPWSTR WINAPI
pSetupStringTableStringFromId(HSTRING_TABLE hStringTable,
                              DWORD dwId)
#if !NT_API
{    PSTRING_TABLE pStringTable;
    static WCHAR empty[] = {0};

    TRACE("%p %x\n", hStringTable, dwId);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        return NULL;
    }

    if (dwId == 0 || dwId > pStringTable->dwMaxSlots)
        return empty;

    return pStringTable->pSlots[dwId - 1].pString;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/**************************************************************************
 * pSetupStringTableStringFromIdEx [SETUPAPI.@]
 *
 * Returns a string for the given string ID.
 *
 * PARAMS
 *     hStringTable [I] Handle to the string table
 *     dwId         [I] String ID
 *     lpBuffer     [I] Pointer to string buffer
 *     lpBufferSize [I/O] Pointer to the size of the string buffer
 *
 * RETURNS
 *     Success: TRUE
 *     Failure: FALSE
 */
BOOL WINAPI
pSetupStringTableStringFromIdEx(HSTRING_TABLE hStringTable,
                                DWORD dwId,
                                LPWSTR lpBuffer,
                                LPDWORD lpBufferLength)
#if !NT_API
{    PSTRING_TABLE pStringTable;
    DWORD dwLength;
    BOOL bResult = FALSE;

    TRACE("%p %x %p %p\n", hStringTable, dwId, lpBuffer, lpBufferLength);

    pStringTable = (PSTRING_TABLE)hStringTable;
    if (pStringTable == NULL)
    {
        ERR("Invalid hStringTable!\n");
        *lpBufferLength = 0;
        return FALSE;
    }

    if (dwId == 0 || dwId > pStringTable->dwMaxSlots ||
        pStringTable->pSlots[dwId - 1].pString == NULL)
    {
        WARN("Invalid string ID!\n");
        *lpBufferLength = 0;
        return FALSE;
    }

    dwLength = (lstrlenW(pStringTable->pSlots[dwId - 1].pString) + 1);
    if (dwLength <= *lpBufferLength)
    {
        lstrcpyW(lpBuffer, pStringTable->pSlots[dwId - 1].pString);
        bResult = TRUE;
    }

    *lpBufferLength = dwLength;

    return bResult;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

#if !NT_API
#else

PSTRING_TABLE WINAPI _pSpUtilsStringTableInitialize(DWORD ExtraDataSize)
{
    PSTRING_TABLE StringTable;
    USHORT Locale;
    DWORD ix;

    ERR("_pSpUtilsStringTableInitialize: ExtraDataSize %X\n", ExtraDataSize);

    StringTable = MyMalloc(sizeof(STRING_TABLE));
    if (!StringTable)
    {
        ERR("_pSpUtilsStringTableInitialize: MyMalloc is failed (%X)\n", sizeof(STRING_TABLE));
        return NULL;
    }
    ZeroMemory(StringTable, sizeof(STRING_TABLE));

    StringTable->ExtraDataSize = ExtraDataSize;

    Locale = GetThreadLocale();

    if ((Locale & 0x3FF) == 0x01F)
        StringTable->Locale = 0x409;
    else
        StringTable->Locale = Locale;

    StringTable->DataBlock = MyMalloc(0x1800); // 6144
    if (!StringTable->DataBlock)
    {
        MyFree(StringTable);
        return NULL;
    }

    StringTable->MaxDataBlockSize = 0x1800;

    for (ix = 0; ix < 509; ix++) // 0x1FD
    {
        *((PDWORD)StringTable->DataBlock + ix) = 0xFFFFFFFF;
    }

    StringTable->CurrentDataSize = (509 * sizeof(DWORD)); // 0x7F4 (2036)

    return StringTable;
}

VOID WINAPI _pSpUtilsStringTableDestroy(PSTRING_TABLE StringTable)
{
    if (StringTable->MaxDataBlockSize)
        MyFree(StringTable->DataBlock);

    MyFree(StringTable);
}

VOID WINAPI GetHash(LPWSTR String, DWORD* OutNumChars, DWORD Flags, DWORD* OutHash)
{
    PWCHAR Ptr;
    DWORD Hash = 0;

    if ((Flags & 0x80000002) == 2)
    {
        CharLowerW(String);
        Flags |= 0x80000000;
    }

    Ptr = String;

    if (Flags & 0x80000000)
    {
        while (*Ptr)
        {
            Hash += *Ptr;
            Ptr++;
        }
    }
    else
    {
        while (*Ptr)
        {
            Hash += (WCHAR)(ULONG_PTR)CharLowerW((PWSTR)(ULONG_PTR)*Ptr);
            Ptr++;
        }
    }

    *OutHash = (Hash % 509);
    *OutNumChars = (Ptr - String);
}

LONG WINAPI _pSpUtilsStringTableLookUpString(PSTRING_TABLE StringTable, LPWSTR String, DWORD* OutNumChars, DWORD* OutHash, PSTRING_ENTRY* OutEntry, DWORD Flags, PVOID ExtraData, DWORD ExtraDataSize)
{
    PSTRING_ENTRY PrevEntry;
    PSTRING_ENTRY RetEntry;
    PSTRING_ENTRY Entry;
    DWORD CmpFlags;
    DWORD Size;
    DWORD Hash;
    int Result;
    LONG Offset;
    LONG RetOffset = -1;

    TRACE("_pSpUtilsStringTableLookUpString: %X, '%S', %X\n", StringTable, String, Flags);

    if (Flags & 1)
        Flags &= ~2;

    GetHash(String, OutNumChars, Flags, &Hash);

    Offset = *((PLONG)StringTable->DataBlock + Hash);
    if (Offset == -1)
    {
        TRACE("_pSpUtilsStringTableLookUpString: Offset == -1\n");
        RetEntry = NULL;
        goto Exit;
    }

    PrevEntry = NULL;
    Entry = Add2Ptr(StringTable->DataBlock, Offset);

    if (Flags & 1)
        CmpFlags = 0;
    else
        CmpFlags = NORM_IGNORECASE;

    while (TRUE)
    {
        Result = CompareStringW(StringTable->Locale, CmpFlags, String, -1, Entry->StringBuffer, -1);

        if (Result != 0)
        {
            Result -= 2;
        }
        else
        {
            Result = CompareStringW(0x800, CmpFlags, String, -1, Entry->StringBuffer, -1);
            if (Result != 0)
            {
                Result = ((Flags & 1) ? wcscmp(String, Entry->StringBuffer) : _wcsicmp(String, Entry->StringBuffer));
            }
        }

        if (Result == 0)
        {
            RetOffset = ((ULONG_PTR)Entry - (ULONG_PTR)StringTable->DataBlock);
            break;
        }

        if (Result < 0)
        {
            RetEntry = PrevEntry;
            goto Exit;
        }

        if (Entry->OffsetToNext == -1)
            break;

        PrevEntry = Entry;
        Entry = Add2Ptr(StringTable->DataBlock, Entry->OffsetToNext);
    }

    RetEntry = Entry;

    if (RetOffset != -1 && ExtraData)
    {
        if (ExtraDataSize < StringTable->ExtraDataSize)
            Size = ExtraDataSize;
        else
            Size = StringTable->ExtraDataSize;

        CopyMemory(ExtraData, &Entry->StringBuffer[*OutNumChars + 1], Size);
    }

Exit:

    if (OutHash)
        *OutHash = Hash;

    if (OutEntry)
        *OutEntry = RetEntry;

    TRACE("_pSpUtilsStringTableLookUpString: ret RetOffset %X (%d)\n", RetOffset, RetOffset);
    return RetOffset;
}

LONG WINAPI _pSpUtilsStringTableAddString(PSTRING_TABLE StringTable, LPWSTR InString, DWORD Flags, PVOID ExtraData, DWORD ExtraDataSize)
{
    LPWSTR String = InString;
    PSTRING_ENTRY NextEntry;
    PSTRING_ENTRY Entry;
    PVOID NewDataBlock;
    DWORD DataSize;
    DWORD NumChars;
    DWORD NewSize;
    DWORD Hash;
    DWORD size;
    BOOL IsNewString = FALSE;
    LONG RetOffset;

    ERR("_pSpUtilsStringTableAddString: %X, '%S', %X\n", StringTable, InString, Flags);

    if (!(Flags & 1))
    {
        if (!(Flags & 0x80000000))
        {
            if (!(Flags & 2))
            {
                String = pSetupDuplicateString(InString);
                if (!String)
                {
                    ERR("_pSpUtilsStringTableAddString: pSetupDuplicateString failed\n");
                    return -1;
                }

                IsNewString = TRUE;
            }

            CharLowerW(String);
        }

        Flags &= ~2;
        Flags |= (0x80000000 | 1);
    }

    //_SEH2_TRY
  
    if (ExtraData && ExtraDataSize > StringTable->ExtraDataSize)
    {
        ERR("_pSpUtilsStringTableAddString: RaiseException! (%X, %X)\n", ExtraDataSize, StringTable->ExtraDataSize);
        RaiseException(0, 0, 0, 0);
    }

    RetOffset = _pSpUtilsStringTableLookUpString(StringTable, String, &NumChars, &Hash, &Entry, Flags, 0, 0);
    if (RetOffset != -1)
    {
        if (ExtraData && (Flags & 4))
        {
            NewDataBlock = &Entry->StringBuffer[NumChars + 1];

            ZeroMemory(NewDataBlock, StringTable->ExtraDataSize);
            CopyMemory(NewDataBlock, ExtraData, ExtraDataSize);
        }

        goto Finish;
    }

    DataSize = (((NumChars + 3) * sizeof(WCHAR)) + StringTable->ExtraDataSize);
    if (DataSize & 3)
        DataSize += (sizeof(DataSize) - (DataSize & 3));

    while (TRUE)
    {
        if ((StringTable->CurrentDataSize + DataSize) <= StringTable->MaxDataBlockSize)
            break;

        /* Increase the MaxDataBlockSize size. */

        size = (StringTable->MaxDataBlockSize / 3 * 2);
        size /= 0x800;
        size += 1;
        size *= 0x800;

        if (size >= 0x100000)
            size = 0x100000;

        if (StringTable->MaxDataBlockSize > (StringTable->MaxDataBlockSize + size))
        {
            NewSize = (StringTable->CurrentDataSize + DataSize);
        }
        else
        {
            NewSize = (StringTable->MaxDataBlockSize + size);
        }

        NewDataBlock = MyRealloc(StringTable->DataBlock, NewSize); // pSetupReallocWithTag, 'DSHJ'
        if (!NewDataBlock)
        {
            NewSize = (StringTable->CurrentDataSize + DataSize);

            NewDataBlock = MyRealloc(StringTable->DataBlock, NewSize); // , 'DSHJ'
            if (!NewDataBlock)
            {
                RetOffset = -1;
                goto Finish;
            }
        }

        if (Entry)
            Entry = Add2Ptr(NewDataBlock,  ((ULONG_PTR)Entry - (ULONG_PTR)StringTable->DataBlock));

        StringTable->DataBlock = NewDataBlock;
        StringTable->MaxDataBlockSize = NewSize;
    }

    NextEntry = Add2Ptr(StringTable->DataBlock, StringTable->CurrentDataSize);

    if (Entry)
    {
        NextEntry->OffsetToNext = Entry->OffsetToNext;
        Entry->OffsetToNext = ((ULONG_PTR)NextEntry - (ULONG_PTR)StringTable->DataBlock);
    }
    else
    {
        NextEntry->OffsetToNext = *((DWORD *)StringTable->DataBlock + Hash);
        *(DWORD *)((ULONG_PTR)StringTable->DataBlock + (Hash * 4)) = ((ULONG_PTR)NextEntry - (ULONG_PTR)StringTable->DataBlock);
    }

    lstrcpyW(NextEntry->StringBuffer, String);

    NewDataBlock = &NextEntry->StringBuffer[NumChars + 1];
    ZeroMemory(NewDataBlock, StringTable->ExtraDataSize);

    if (ExtraData)
        CopyMemory(NewDataBlock, ExtraData, ExtraDataSize);

    StringTable->CurrentDataSize += DataSize;

    RetOffset = ((ULONG_PTR)NextEntry - (ULONG_PTR)StringTable->DataBlock);

Finish:

    //_SEH2_END;

    if (IsNewString)
        MyFree(String);//pSetupFree

    ERR("_pSpUtilsStringTableAddString: ret RetOffset %X (%d)\n", RetOffset, RetOffset);
    return RetOffset;
}

PWCHAR WINAPI _pSpUtilsStringTableStringFromId(PSTRING_TABLE StringTable, DWORD Id)
{
    PSTRING_ENTRY StringEntry;
    StringEntry = Add2Ptr(StringTable->DataBlock, Id);
    return StringEntry->StringBuffer;
}

VOID _pSpUtilsStringTableTrim(PSTRING_TABLE InStringTable)
{
    PSTRING_TABLE NewStringTable;

    NewStringTable = MyRealloc(InStringTable->DataBlock, InStringTable->CurrentDataSize); // pSetupReallocWithTag //'DSHJ'
    if (NewStringTable)
    {
        InStringTable->DataBlock = NewStringTable;
        InStringTable->MaxDataBlockSize = InStringTable->CurrentDataSize;
    }
}

ULONG _pSpUtilsStringTableGetDataBlock(PSTRING_TABLE StringTable, PVOID* OutDataBlock)
{
    *OutDataBlock = StringTable->DataBlock;
    return StringTable->CurrentDataSize;
}

PSTRING_TABLE WINAPI _pSpUtilsStringTableInitializeFromMemoryMappedFile(PVOID DataBlock, DWORD BlockSize, LCID Locale, DWORD ExtraDataCount)
{
    PSTRING_TABLE StringTable;

    StringTable = MyMalloc(sizeof(STRING_TABLE));//pSetupDebugMallocWithTag('SSHJ')
    if (!StringTable)
    {
        ERR("_pSpUtilsStringTableInitializeFromMemoryMappedFile: StringTable is NULL\n");
        return NULL;
    }

    StringTable->DataBlock = DataBlock;
    StringTable->CurrentDataSize = BlockSize;
    StringTable->MaxDataBlockSize = 0;
    StringTable->PrivateResource.Mutex = NULL;
    StringTable->PrivateResource.Event = NULL;
    StringTable->ExtraDataSize = ExtraDataCount;

    if ((Locale & 0x3FF) == 0x01F)
        StringTable->Locale = 0x409;
    else
        StringTable->Locale = (WORD)Locale;

    return StringTable;
}

#endif

/* EOF */
