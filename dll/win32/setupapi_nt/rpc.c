/*
 * RPC support routines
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

static RPC_BINDING_HANDLE LocalBindingHandle = NULL;
static HSTRING_TABLE LocalStringTable = NULL;

#else

LUID gLuidLoadDriverPrivilege = {0, 0};
LUID gLuidUndockPrivilege = {0, 0};

#endif

/* FUNCTIONS *****************************************************************/

#if !NT_API

RPC_STATUS
PnpBindRpc(LPCWSTR pszMachine,
           RPC_BINDING_HANDLE* BindingHandle)
{
    PWSTR pszStringBinding = NULL;
    RPC_STATUS Status;

    Status = RpcStringBindingComposeW(NULL,
                                      L"ncacn_np",
                                      (LPWSTR)pszMachine,
                                      L"\\pipe\\plugplay",
                                      NULL,
                                      &pszStringBinding);
    if (Status != RPC_S_OK)
        return Status;

    Status = RpcBindingFromStringBindingW(pszStringBinding,
                                          BindingHandle);

    RpcStringFreeW(&pszStringBinding);

    return Status;
}

RPC_STATUS
PnpUnbindRpc(RPC_BINDING_HANDLE *BindingHandle)
{
    if (BindingHandle != NULL)
    {
        RpcBindingFree(*BindingHandle);
        *BindingHandle = NULL;
    }

    return RPC_S_OK;
}

BOOL
PnpGetLocalHandles(RPC_BINDING_HANDLE *BindingHandle,
                   HSTRING_TABLE *StringTable)
{
    if (LocalBindingHandle != NULL)
    {
        if (BindingHandle != NULL)
            *BindingHandle = LocalBindingHandle;

        if (StringTable != NULL)
            *StringTable = LocalStringTable;

        return TRUE;
    }

    LocalStringTable = pSetupStringTableInitialize();
    if (LocalStringTable == NULL)
        return FALSE;

    if (PnpBindRpc(NULL, &LocalBindingHandle) != RPC_S_OK)
    {
        pSetupStringTableDestroy(LocalStringTable);
        return FALSE;
    }

    pSetupStringTableAddString(LocalStringTable, L"PLT", 1);

    if (BindingHandle != NULL)
        *BindingHandle = LocalBindingHandle;

    if (StringTable != NULL)
        *StringTable = LocalStringTable;

    return TRUE;
}

RPC_STATUS
PnpUnbindLocalBindingHandle(VOID)
{
    pSetupStringTableDestroy(LocalStringTable);
    LocalStringTable = NULL;
    return PnpUnbindRpc(&LocalBindingHandle);
}

#else

BOOL WINAPI EnablePnPPrivileges()
{
    PTOKEN_PRIVILEGES Token;
    HANDLE TokenHandle;
    BOOL Result;

    if (!gLuidLoadDriverPrivilege.LowPart &&
        !gLuidLoadDriverPrivilege.HighPart)
    {
        if (!LookupPrivilegeValue(NULL, L"SeLoadDriverPrivilege", &gLuidLoadDriverPrivilege))
        {
            //DbgPrintEx(0x23, 0x80000001, "CFGMGR32: LookupPrivilegeValue failed, error = %d\n", GetLastError());
            ERR("EnablePnPPrivileges: LookupPrivilegeValue failed (%X)\n", GetLastError());
            return FALSE;
        }
    }
    if (!gLuidUndockPrivilege.LowPart &&
        !gLuidUndockPrivilege.HighPart)
    {
        if (!LookupPrivilegeValue(NULL, L"SeUndockPrivilege", &gLuidUndockPrivilege))
        {
            //DbgPrintEx(0x23, 0x80000001, "CFGMGR32: LookupPrivilegeValue failed, error = %d\n", GetLastError());
            ERR("EnablePnPPrivileges: LookupPrivilegeValue failed (%X)\n", GetLastError());
            return FALSE;
        }
    }

    if (!OpenThreadToken(GetCurrentThread(), 0x20, 1, &TokenHandle))
    {
        if (GetLastError() != ERROR_NO_TOKEN)
        {
            //DbgPrintEx(0x23, 0x80000001, "CFGMGR32: OpenThreadToken returned %d\n", GetLastError());
            ERR("EnablePnPPrivileges: OpenThreadToken returned %X\n", GetLastError());
            return FALSE;
        }

        if (!OpenProcessToken(GetCurrentProcess(), 0x20, &TokenHandle))
        {
            //DbgPrintEx(0x23, 0x80000001, "CFGMGR32: OpenProcessToken returned %d\n", GetLastError());
            ERR("EnablePnPPrivileges: OpenProcessToken returned  (%X)\n", GetLastError());
            return FALSE;
        }
    }

    Token = MyMalloc(sizeof(TOKEN_PRIVILEGES) + sizeof(LUID_AND_ATTRIBUTES));//pSetupMalloc//0x1C
    if (!Token)
    {
        ERR("EnablePnPPrivileges: MyMalloc failed\n");
        CloseHandle(TokenHandle);
        return FALSE;
    }

    Token->PrivilegeCount = 2;

    Token->Privileges[0].Luid = gLuidLoadDriverPrivilege;
    Token->Privileges[0].Attributes = 2;

    Token->Privileges[1].Luid = gLuidUndockPrivilege;
    Token->Privileges[1].Attributes = 2;

    Result = AdjustTokenPrivileges(TokenHandle, FALSE, Token, 0, NULL, NULL);
    if (!Result)
    {
        //DbgPrintEx(0x23, 0x80000001, "CFGMGR32: AdjustTokenPrivileges failed: %u\n", GetLastError());
        ERR("EnablePnPPrivileges: AdjustTokenPrivileges failed (%X)\n", GetLastError());
    }

    MyFree(Token);//pSetupFree
    CloseHandle(TokenHandle);

    return Result;
}

#endif

void __RPC_FAR * __RPC_USER
midl_user_allocate(SIZE_T len)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len);
}

void __RPC_USER
midl_user_free(void __RPC_FAR * ptr)
{
    HeapFree(GetProcessHeap(), 0, ptr);
}

/* EOF */
