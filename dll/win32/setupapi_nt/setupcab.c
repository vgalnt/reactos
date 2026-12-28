/* 
 * Setupapi cabinet routines
 *
 * Copyright 2003 Gregory M. Turner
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
 *
 *
 * Many useful traces are commented in code, uncomment them if you have
 * trouble and run with WINEDEBUG=+setupapi
 * 
 */

/* INCLUDES ******************************************************************/

#include "setupapi_private.h"
#include <fcntl.h>
#include <share.h>
#include <fdi.h>

/* GLOBALS *******************************************************************/

#if !NT_API

HINSTANCE hInstance = NULL;
OSVERSIONINFOEXW OsVersionInfo;

static HINSTANCE CABINET_hInstance = NULL;

#else

PDRV_SEARCH_DATA GlobalDrvSearchInProgressList;
PRIVATE_RESOURCE GlobalDrvSearchLock;
OSVERSIONINFOEXW OsVersionInfo; // OSVERSIONINFOEX OSVersionInfo
CRITICAL_SECTION ImageHlpMutex;
HANDLE MyDllModuleHandle;
LPCWSTR SystemSourcePath = NULL;
LPCWSTR DriversDirectory = NULL;
LPCWSTR SystemDirectory = NULL;
LPCWSTR InfSearchPaths = NULL;
LPCWSTR InfDirectory = NULL;
LPCWSTR OsDirectory = NULL; // WindowsDirectory
DWORD GlobalSetupFlagsOverride = 0xC0;
DWORD GlobalSetupFlags = 0;
DWORD DoneInitialization = 0;
DWORD DoneCleanup = 0;
BOOL DoneCriticalSections = FALSE;
BOOL GuiSetupInProgress = FALSE;
BOOL InInitialization = FALSE;

DWORD ExcludeFromSelectListUb;
WCHAR pszExcludeFromSelectList[3][32] =
{
    L"ExcludeFromSelect",
    L"ExcludeFromSelect",
    L"ExcludeFromSelect"
};

#endif

/* TYPES *********************************************************************/

#if !NT_API

static HFDI (__cdecl *sc_FDICreate)(PFNALLOC, PFNFREE, PFNOPEN,
                PFNREAD, PFNWRITE, PFNCLOSE, PFNSEEK, int, PERF);

static BOOL (__cdecl *sc_FDICopy)(HFDI, char *, char *, int,
                PFNFDINOTIFY, PFNFDIDECRYPT, void *);

static BOOL (__cdecl *sc_FDIDestroy)(HFDI);

#define SC_HSC_A_MAGIC 0xACABFEED
typedef struct {
  UINT magic;
  HFDI hfdi;
  PSP_FILE_CALLBACK_A msghandler;
  PVOID context;
  CHAR most_recent_cabinet_name[MAX_PATH];
  CHAR most_recent_target[MAX_PATH];
} SC_HSC_A, *PSC_HSC_A;

#define SC_HSC_W_MAGIC 0x0CABFEED
typedef struct {
  UINT magic;
  HFDI hfdi;
  PSP_FILE_CALLBACK_W msghandler;
  PVOID context;
  WCHAR most_recent_cabinet_name[MAX_PATH];
  WCHAR most_recent_target[MAX_PATH];
} SC_HSC_W, *PSC_HSC_W;

#else
#endif

/* FUNCTIONS *****************************************************************/

#if !NT_API

static BOOL LoadCABINETDll(void)
{
  if (!CABINET_hInstance) {
    CABINET_hInstance = LoadLibraryA("cabinet.dll");
    if (CABINET_hInstance)  {
      sc_FDICreate = (void *)GetProcAddress(CABINET_hInstance, "FDICreate");
      sc_FDICopy = (void *)GetProcAddress(CABINET_hInstance, "FDICopy");
      sc_FDIDestroy = (void *)GetProcAddress(CABINET_hInstance, "FDIDestroy");
      return TRUE;
    } else {
      ERR("load cabinet dll failed.\n");
      return FALSE;
    }
  } else
    return TRUE;
}

/* FDICreate callbacks */

static void * CDECL sc_cb_alloc(ULONG cb)
{
  return HeapAlloc(GetProcessHeap(), 0, cb);
}

static void CDECL sc_cb_free(void *pv)
{
  HeapFree(GetProcessHeap(), 0, pv);
}

static INT_PTR CDECL sc_cb_open(char *pszFile, int oflag, int pmode)
{
  DWORD creation = 0, sharing = 0;
  int ioflag = 0;
  INT_PTR ret = 0;
  SECURITY_ATTRIBUTES sa;

  /* TRACE("(pszFile == %s, oflag == %d, pmode == %d)\n", debugstr_a(pszFile), oflag, pmode); */

  switch(oflag & (_O_RDONLY | _O_WRONLY | _O_RDWR)) {
  case _O_RDONLY:
    ioflag |= GENERIC_READ;
    break;
  case _O_WRONLY:
    ioflag |= GENERIC_WRITE;
    break;
  case _O_RDWR:
    ioflag |= GENERIC_READ | GENERIC_WRITE;
    break;
  case _O_WRONLY | _O_RDWR: /* hmmm.. */
    ERR("_O_WRONLY & _O_RDWR in oflag?\n");
    return -1;
  }

  if (oflag & _O_CREAT) {
    if (oflag & _O_EXCL)
      creation = CREATE_NEW;
    else if (oflag & _O_TRUNC)
      creation = CREATE_ALWAYS;
    else
      creation = OPEN_ALWAYS;
  } else  /* no _O_CREAT */ {
    if (oflag & _O_TRUNC)
      creation = TRUNCATE_EXISTING;
    else
      creation = OPEN_EXISTING;
  }

  switch( pmode & 0x70 ) {
    case _SH_DENYRW:
      sharing = 0L;
      break;
    case _SH_DENYWR:
      sharing = FILE_SHARE_READ;
      break;
    case _SH_DENYRD:
      sharing = FILE_SHARE_WRITE;
      break;
    case _SH_COMPAT:
    case _SH_DENYNO:
      sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
      break;
    default:
      ERR("<-- -1 (Unhandled pmode 0x%x)\n", pmode);
      return -1;
  }

  if (oflag & ~(_O_BINARY | _O_TRUNC | _O_EXCL | _O_CREAT | _O_RDWR | _O_WRONLY | _O_NOINHERIT))
    WARN("unsupported oflag 0x%04x\n",oflag);

  sa.nLength              = sizeof( SECURITY_ATTRIBUTES );
  sa.lpSecurityDescriptor = NULL;
  sa.bInheritHandle       = !(ioflag & _O_NOINHERIT);

  ret = (INT_PTR) CreateFileA(pszFile, ioflag, sharing, &sa, creation, FILE_ATTRIBUTE_NORMAL, NULL);

  /* TRACE("<-- %d\n", ret); */

  return ret;
}

static UINT CDECL sc_cb_read(INT_PTR hf, void *pv, UINT cb)
{
  DWORD num_read;
  BOOL rslt;

  /* TRACE("(hf == %d, pv == ^%p, cb == %u)\n", hf, pv, cb); */

  rslt = ReadFile((HANDLE) hf, pv, cb, &num_read, NULL);

  /* eof and failure both give "-1" return */
  if ((! rslt) || ((cb > 0) && (num_read == 0))) {
    /* TRACE("<-- -1\n"); */
    return -1;
  }

  /* TRACE("<-- %lu\n", num_read); */
  return num_read;
}

static UINT CDECL sc_cb_write(INT_PTR hf, void *pv, UINT cb)
{
  DWORD num_written;
  /* BOOL rv; */

  /* TRACE("(hf == %d, pv == ^%p, cb == %u)\n", hf, pv, cb); */

  if ( /* (rv = */ WriteFile((HANDLE) hf, pv, cb, &num_written, NULL) /* ) */
       && (num_written == cb)) {
    /* TRACE("<-- %lu\n", num_written); */
    return num_written;
  } else {
    /* TRACE("rv == %d, num_written == %lu, cb == %u\n", rv, num_written,cb); */
    /* TRACE("<-- -1\n"); */
    return -1;
  }
}

static int CDECL sc_cb_close(INT_PTR hf)
{
  /* TRACE("(hf == %d)\n", hf); */

  if (CloseHandle((HANDLE) hf))
    return 0;
  else
    return -1;
}

static LONG CDECL sc_cb_lseek(INT_PTR hf, LONG dist, int seektype)
{
  DWORD ret;

  /* TRACE("(hf == %d, dist == %ld, seektype == %d)\n", hf, dist, seektype); */

  if (seektype < 0 || seektype > 2)
    return -1;

  if (((ret = SetFilePointer((HANDLE) hf, dist, NULL, seektype)) != INVALID_SET_FILE_POINTER) || !GetLastError()) {
    /* TRACE("<-- %lu\n", ret); */
    return ret;
  } else {
    /* TRACE("<-- -1\n"); */
    return -1;
  }
}

#define SIZEOF_MYSTERIO (MAX_PATH*3)

/* FDICopy callbacks */

static INT_PTR CDECL sc_FNNOTIFY_A(FDINOTIFICATIONTYPE fdint, PFDINOTIFICATION pfdin)
{
  FILE_IN_CABINET_INFO_A fici;
  PSC_HSC_A phsc;
  CABINET_INFO_A ci;
  FILEPATHS_A fp;
  UINT err;

  CHAR mysterio[SIZEOF_MYSTERIO]; /* how big? undocumented! probably 256... */

  memset(mysterio, 0, SIZEOF_MYSTERIO);

  TRACE("(fdint == %d, pfdin == ^%p)\n", fdint, pfdin);

  if (pfdin && pfdin->pv && (((PSC_HSC_A) pfdin->pv)->magic == SC_HSC_A_MAGIC))
    phsc = pfdin->pv;
  else {
    ERR("pv %p is not an SC_HSC_A.\n", (pfdin) ? pfdin->pv : NULL);
    return -1;
  }

  switch (fdint) {
  case fdintCABINET_INFO:
    TRACE("Cabinet info notification\n");
    /* TRACE("  Cabinet name: %s\n", debugstr_a(pfdin->psz1));
    TRACE("  Cabinet disk: %s\n", debugstr_a(pfdin->psz2));
    TRACE("  Cabinet path: %s\n", debugstr_a(pfdin->psz3));
    TRACE("  Cabinet Set#: %d\n", pfdin->setID);
    TRACE("  Cabinet Cab#: %d\n", pfdin->iCabinet); */
    WARN("SPFILENOTIFY_CABINETINFO undocumented: guess implementation.\n");
    ci.CabinetFile = phsc->most_recent_cabinet_name;
    ci.CabinetPath = pfdin->psz3;
    ci.DiskName = pfdin->psz2;
    ci.SetId = pfdin->setID;
    ci.CabinetNumber = pfdin->iCabinet;
    phsc->msghandler(phsc->context, SPFILENOTIFY_CABINETINFO, (UINT_PTR) &ci, 0);
    return 0;
  case fdintPARTIAL_FILE:
    TRACE("Partial file notification\n");
    /* TRACE("  Partial file name: %s\n", debugstr_a(pfdin->psz1)); */
    return 0;
  case fdintCOPY_FILE:
    TRACE("Copy file notification\n");
    TRACE("  File name: %s\n", debugstr_a(pfdin->psz1));
    /* TRACE("  File size: %ld\n", pfdin->cb);
    TRACE("  File date: %u\n", pfdin->date);
    TRACE("  File time: %u\n", pfdin->time);
    TRACE("  File attr: %u\n", pfdin->attribs); */
    fici.NameInCabinet = pfdin->psz1;
    fici.FileSize = pfdin->cb;
    fici.Win32Error = 0;
    fici.DosDate = pfdin->date;
    fici.DosTime = pfdin->time;
    fici.DosAttribs = pfdin->attribs;
    memset(fici.FullTargetName, 0, MAX_PATH);
    err = phsc->msghandler(phsc->context, SPFILENOTIFY_FILEINCABINET,
                           (UINT_PTR)&fici, (UINT_PTR)pfdin->psz1);
    if (err == FILEOP_DOIT) {
      TRACE("  Callback specified filename: %s\n", debugstr_a(fici.FullTargetName));
      if (!fici.FullTargetName[0]) {
        WARN("  Empty return string causing abort.\n");
        SetLastError(ERROR_PATH_NOT_FOUND);
        return -1;
      }
      strcpy( phsc->most_recent_target, fici.FullTargetName );
      return sc_cb_open(fici.FullTargetName, _O_BINARY | _O_CREAT | _O_WRONLY,  _S_IREAD | _S_IWRITE);
    } else {
      TRACE("  Callback skipped file.\n");
      return 0;
    }
  case fdintCLOSE_FILE_INFO:
    TRACE("Close file notification\n");
    /* TRACE("  File name: %s\n", debugstr_a(pfdin->psz1));
    TRACE("  Exec file? %s\n", (pfdin->cb) ? "Yes" : "No");
    TRACE("  File hndl: %d\n", pfdin->hf); */
    fp.Source = phsc->most_recent_cabinet_name;
    fp.Target = phsc->most_recent_target;
    fp.Win32Error = 0;
    fp.Flags = 0;
    /* the following should be a fixme -- but it occurs too many times */
    WARN("Should set file date/time/attribs (and execute files?)\n");
    if (sc_cb_close(pfdin->hf))
      WARN("_close failed.\n");
    err = phsc->msghandler(phsc->context, SPFILENOTIFY_FILEEXTRACTED, (UINT_PTR)&fp, 0);
    if (err) {
      SetLastError(err);
      return FALSE;
    } else
      return TRUE;
  case fdintNEXT_CABINET:
    TRACE("Next cabinet notification\n");
    /* TRACE("  Cabinet name: %s\n", debugstr_a(pfdin->psz1));
    TRACE("  Cabinet disk: %s\n", debugstr_a(pfdin->psz2));
    TRACE("  Cabinet path: %s\n", debugstr_a(pfdin->psz3));
    TRACE("  Cabinet Set#: %d\n", pfdin->setID);
    TRACE("  Cabinet Cab#: %d\n", pfdin->iCabinet); */
    ci.CabinetFile = pfdin->psz1;
    ci.CabinetPath = pfdin->psz3;
    ci.DiskName = pfdin->psz2;
    ci.SetId = pfdin->setID;
    ci.CabinetNumber = pfdin->iCabinet;
    /* remember the new cabinet name */
    strcpy(phsc->most_recent_cabinet_name, pfdin->psz1);
    err = phsc->msghandler(phsc->context, SPFILENOTIFY_NEEDNEWCABINET, (UINT_PTR)&ci, (UINT_PTR)mysterio);
    if (err) {
      SetLastError(err);
      return -1;
    } else {
      if (mysterio[0]) {
        /* some easy paranoia.  no such carefulness exists on the wide API IIRC */
        lstrcpynA(pfdin->psz3, mysterio, SIZEOF_MYSTERIO);
      }
      return 0;
    }
  default:
    FIXME("Unknown notification type %d.\n", fdint);
    return 0;
  }
}

static INT_PTR CDECL sc_FNNOTIFY_W(FDINOTIFICATIONTYPE fdint, PFDINOTIFICATION pfdin)
{
  FILE_IN_CABINET_INFO_W fici;
  PSC_HSC_W phsc;
  CABINET_INFO_W ci;
  FILEPATHS_W fp;
  UINT err;
  int len;

  WCHAR mysterio[SIZEOF_MYSTERIO]; /* how big? undocumented! */
  WCHAR buf[MAX_PATH], buf2[MAX_PATH];
  CHAR charbuf[MAX_PATH];

  memset(mysterio, 0, SIZEOF_MYSTERIO * sizeof(WCHAR));
  memset(buf, 0, MAX_PATH * sizeof(WCHAR));
  memset(buf2, 0, MAX_PATH * sizeof(WCHAR));
  memset(charbuf, 0, MAX_PATH);

  TRACE("(fdint == %d, pfdin == ^%p)\n", fdint, pfdin);

  if (pfdin && pfdin->pv && (((PSC_HSC_W) pfdin->pv)->magic == SC_HSC_W_MAGIC))
    phsc = pfdin->pv;
  else {
    ERR("pv %p is not an SC_HSC_W.\n", (pfdin) ? pfdin->pv : NULL);
    return -1;
  }

  switch (fdint) {
  case fdintCABINET_INFO:
    TRACE("Cabinet info notification\n");
    /* TRACE("  Cabinet name: %s\n", debugstr_a(pfdin->psz1));
    TRACE("  Cabinet disk: %s\n", debugstr_a(pfdin->psz2));
    TRACE("  Cabinet path: %s\n", debugstr_a(pfdin->psz3));
    TRACE("  Cabinet Set#: %d\n", pfdin->setID);
    TRACE("  Cabinet Cab#: %d\n", pfdin->iCabinet); */
    WARN("SPFILENOTIFY_CABINETINFO undocumented: guess implementation.\n");
    ci.CabinetFile = phsc->most_recent_cabinet_name;
    len = 1 + MultiByteToWideChar(CP_ACP, 0, pfdin->psz3, -1, buf, MAX_PATH);
    if ((len > MAX_PATH) || (len <= 1))
      buf[0] = '\0';
    ci.CabinetPath = buf;
    len = 1 + MultiByteToWideChar(CP_ACP, 0, pfdin->psz2, -1, buf2, MAX_PATH);
    if ((len > MAX_PATH) || (len <= 1))
      buf2[0] = '\0';
    ci.DiskName = buf2;
    ci.SetId = pfdin->setID;
    ci.CabinetNumber = pfdin->iCabinet;
    phsc->msghandler(phsc->context, SPFILENOTIFY_CABINETINFO, (UINT_PTR)&ci, 0);
    return 0;
  case fdintPARTIAL_FILE:
    TRACE("Partial file notification\n");
    /* TRACE("  Partial file name: %s\n", debugstr_a(pfdin->psz1)); */
    return 0;
  case fdintCOPY_FILE:
    TRACE("Copy file notification\n");
    TRACE("  File name: %s\n", debugstr_a(pfdin->psz1));
    /* TRACE("  File size: %ld\n", pfdin->cb);
    TRACE("  File date: %u\n", pfdin->date);
    TRACE("  File time: %u\n", pfdin->time);
    TRACE("  File attr: %u\n", pfdin->attribs); */
    len = 1 + MultiByteToWideChar(CP_ACP, 0, pfdin->psz1, -1, buf2, MAX_PATH);
    if ((len > MAX_PATH) || (len <= 1))
      buf2[0] = '\0';
    fici.NameInCabinet = buf2;
    fici.FileSize = pfdin->cb;
    fici.Win32Error = 0;
    fici.DosDate = pfdin->date;
    fici.DosTime = pfdin->time;
    fici.DosAttribs = pfdin->attribs;
    memset(fici.FullTargetName, 0, MAX_PATH * sizeof(WCHAR));
    err = phsc->msghandler(phsc->context, SPFILENOTIFY_FILEINCABINET,
                           (UINT_PTR)&fici, (UINT_PTR)pfdin->psz1);
    if (err == FILEOP_DOIT) {
      TRACE("  Callback specified filename: %s\n", debugstr_w(fici.FullTargetName));
      if (fici.FullTargetName[0]) {
        len = strlenW(fici.FullTargetName) + 1;
        if ((len > MAX_PATH ) || (len <= 1))
          return 0;
        if (!WideCharToMultiByte(CP_ACP, 0, fici.FullTargetName, len, charbuf, MAX_PATH, 0, 0))
          return 0;
      } else {
        WARN("Empty buffer string caused abort.\n");
        SetLastError(ERROR_PATH_NOT_FOUND);
        return -1;
      }
      strcpyW( phsc->most_recent_target, fici.FullTargetName );
      return sc_cb_open(charbuf, _O_BINARY | _O_CREAT | _O_WRONLY,  _S_IREAD | _S_IWRITE);
    } else {
      TRACE("  Callback skipped file.\n");
      return 0;
    }
  case fdintCLOSE_FILE_INFO:
    TRACE("Close file notification\n");
    /* TRACE("  File name: %s\n", debugstr_a(pfdin->psz1));
    TRACE("  Exec file? %s\n", (pfdin->cb) ? "Yes" : "No");
    TRACE("  File hndl: %d\n", pfdin->hf); */
    fp.Source = phsc->most_recent_cabinet_name;
    fp.Target = phsc->most_recent_target;
    fp.Win32Error = 0;
    fp.Flags = 0;
    /* a valid fixme -- but occurs too many times */
    /* FIXME("Should set file date/time/attribs (and execute files?)\n"); */
    if (sc_cb_close(pfdin->hf))
      WARN("_close failed.\n");
    err = phsc->msghandler(phsc->context, SPFILENOTIFY_FILEEXTRACTED, (UINT_PTR)&fp, 0);
    if (err) {
      SetLastError(err);
      return FALSE;
    } else
      return TRUE;
  case fdintNEXT_CABINET:
    TRACE("Next cabinet notification\n");
    /* TRACE("  Cabinet name: %s\n", debugstr_a(pfdin->psz1));
    TRACE("  Cabinet disk: %s\n", debugstr_a(pfdin->psz2));
    TRACE("  Cabinet path: %s\n", debugstr_a(pfdin->psz3));
    TRACE("  Cabinet Set#: %d\n", pfdin->setID);
    TRACE("  Cabinet Cab#: %d\n", pfdin->iCabinet); */
    /* remember the new cabinet name */
    len = 1 + MultiByteToWideChar(CP_ACP, 0, pfdin->psz1, -1, phsc->most_recent_cabinet_name, MAX_PATH);
    if ((len > MAX_PATH) || (len <= 1))
      phsc->most_recent_cabinet_name[0] = '\0';
    ci.CabinetFile = phsc->most_recent_cabinet_name;
    len = 1 + MultiByteToWideChar(CP_ACP, 0, pfdin->psz3, -1, buf, MAX_PATH);
    if ((len > MAX_PATH) || (len <= 1))
      buf[0] = '\0';
    ci.CabinetPath = buf;
    len = 1 + MultiByteToWideChar(CP_ACP, 0, pfdin->psz2, -1, buf2, MAX_PATH);
    if ((len > MAX_PATH) || (len <= 1))
      buf2[0] = '\0';
    ci.DiskName = buf2;
    ci.SetId = pfdin->setID;
    ci.CabinetNumber = pfdin->iCabinet;
    err = phsc->msghandler(phsc->context, SPFILENOTIFY_NEEDNEWCABINET, (UINT_PTR)&ci, (UINT_PTR)mysterio);
    if (err) {
      SetLastError(err);
      return -1;
    } else {
      if (mysterio[0]) {
        len = strlenW(mysterio) + 1;
        if ((len > 255) || (len <= 1))
          return 0;
        if (!WideCharToMultiByte(CP_ACP, 0, mysterio, len, pfdin->psz3, 255, 0, 0))
          return 0;
      }
      return 0;
    }
  default:
    FIXME("Unknown notification type %d.\n", fdint);
    return 0;
  }
}

#else

BOOL InitPrivateResource(PPRIVATE_RESOURCE OutRes)
{
    OutRes->Event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!OutRes->Event)
    {
        ERR("InitPrivateResource: CreateEventW() is failed\n");
        return FALSE;
    }

    OutRes->Mutex = CreateMutexW(NULL, FALSE, NULL);
    if (OutRes->Mutex)
        return TRUE;

    ERR("InitPrivateResource: CreateMutexW() is failed\n");

    CloseHandle(OutRes->Event);

    return FALSE;
}

BOOL DestroyPrivateResource(PPRIVATE_RESOURCE PrivateResource)
{
    HANDLE Mutex;
    HANDLE Event;

    Mutex = PrivateResource->Mutex;
    Event = PrivateResource->Event;

    PrivateResource->Mutex = NULL;
    PrivateResource->Event = NULL;

    CloseHandle(Mutex);
    SetEvent(Event);

    return CloseHandle(Event);
}

BOOL InitDrvSearchInProgressList(VOID)
{
    GlobalDrvSearchInProgressList = NULL;
    return InitPrivateResource(&GlobalDrvSearchLock);
}

BOOL DestroyDrvSearchInProgressList(VOID)
{
    PDRV_SEARCH_DATA Entry;

    if (!BeginSynchronizedAccess(&GlobalDrvSearchLock))
    {
        return FALSE;
    }

    for (Entry = GlobalDrvSearchInProgressList; Entry; Entry = Entry->Next)
        SetEvent(Entry->Event);

    DestroyPrivateResource(&GlobalDrvSearchLock);

    return TRUE;
}

BOOL pGetGuiSetupInProgress(VOID)
{
    DWORD Err;
    DWORD Type;
    DWORD InProgress;
    DWORD DataSize = sizeof(InProgress);
    HKEY Key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"System\\Setup", 0, KEY_READ, &Key) != ERROR_SUCCESS)
    {
        ERR("pGetGuiSetupInProgress: ret FALSE\n");
        return FALSE;
    }

    Err = RegQueryValueExW(Key, L"SystemSetupInProgress", 0, &Type, (LPBYTE)&InProgress, &DataSize);

    RegCloseKey(Key);

    if (Err != ERROR_SUCCESS)
    {
        ERR("pGetGuiSetupInProgress: ret FALSE\n");
        return FALSE;
    }

    if (InProgress)
    {
        ERR("pGetGuiSetupInProgress: InProgress is TRUE\n");
        return TRUE;
    }

    ERR("pGetGuiSetupInProgress: ret FALSE\n");
    return FALSE;
}

BOOL IsInteractiveWindowStation(VOID)
{
    USEROBJECTFLAGS Flags;
    HWINSTA WindowStation;
    DWORD LengthNeeded;

    WindowStation = GetProcessWindowStation();
    if (!WindowStation)
    {
        return TRUE;
    }

    if (!GetUserObjectInformationW(WindowStation, 1, &Flags, sizeof(Flags), &LengthNeeded))
        return TRUE;

    if (!(Flags.dwFlags & 1))
    {
        ERR("IsInteractiveWindowStation: ret FALSE\n");
    }

    return ((Flags.dwFlags & 1) == 1);
}

DWORD WINAPI DelimStringToMultiSz(PWCHAR String, DWORD NumSymbols, WCHAR Separator)
{
    PWCHAR CurrentStart;
    PWCHAR CurrentEnd = NULL;
    PWCHAR CurrentChar;
    PWCHAR StringEnd;
    PWCHAR pChar;
    WCHAR Char;
    DWORD Count = 0;
    BOOL IsStartQuotes;

    ERR("DelimStringToMultiSz: '%S'\n", String);

    pChar = String;
    CurrentStart = String;
    StringEnd = &String[NumSymbols];

    for (pChar = String; pChar < StringEnd; pChar++)
    {
        if (pChar[0] == 0)
            goto Finish;

        if (!IsWhitespace(pChar))
            break;
    }

    IsStartQuotes = FALSE;
    CurrentChar = String;

    for (; pChar < StringEnd; pChar++)
    {
        Char = pChar[0];

        if (Char == '"')
        {
            IsStartQuotes = (IsStartQuotes == FALSE);
            continue;
        }

        if (Char && (IsStartQuotes || Char != Separator))
        {
            if (!IsWhitespace(&Char))
                CurrentEnd = CurrentChar;

            *CurrentChar = Char;
            CurrentChar++;

            continue;
        }

        if (CurrentEnd)
        {
            CurrentEnd[1] = 0;
            CurrentChar = (CurrentEnd + 2);
            CurrentStart = CurrentChar;
            Count++;
            CurrentEnd = 0;
        }
        else
        {
            CurrentChar = CurrentStart;
        }

        if (Char)
        {
            pChar++;
            if (pChar >= StringEnd)
                break;

            while (TRUE)
            {
                Char = pChar[0];
                if (!Char)
                    break;

                if (!IsWhitespace(&Char))
                {
                    pChar--;
                    break;
                }

                pChar++;
                if (pChar >= StringEnd)
                    break;
            }
        }

        if (pChar >= StringEnd || !Char)
            break;
    }

Finish:

    if (CurrentEnd)
    {
        CurrentStart = (CurrentEnd + 1);
        *CurrentStart = 0;
        CurrentStart++;
        Count++;
    }
    else if (CurrentStart == String)
    {
        *CurrentStart = 0;
        CurrentStart++;
        Count++;
    }

    *CurrentStart = 0;

    return Count;
}

DWORD WINAPI MultiSzFromSearchControl(DWORD SearchControl, PWCHAR SearchPath, DWORD ListLength, DWORD* OutSize)
{
    PCWSTR Path1;
    PCWSTR Path2;
    PWCHAR TempPath;
    HKEY Key;
    DWORD Length1;
    DWORD Length2;
    DWORD RegType;
    DWORD Length;
    DWORD Count;
    DWORD Size;
    DWORD Err;
    BOOL IsNoDevicePath;

    if (!SearchPath)
    {
        ERR("MultiSzFromSearchControl: ERROR_INVALID_PARAMETER\n");
        return ERROR_INVALID_PARAMETER;
    }

    Err = ERROR_SUCCESS;
    IsNoDevicePath = FALSE;

    if (SearchControl == INFINFO_INF_PATH_LIST_SEARCH)
    {
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &Key) != ERROR_SUCCESS)
        {
            IsNoDevicePath = TRUE;
        }
        else
        {
            TempPath = NULL;

            _SEH2_TRY
            {
                Size = (ListLength * sizeof(WCHAR));
                Err = RegQueryValueExW(Key, L"DevicePath", NULL, &RegType, (LPBYTE)SearchPath, &Size);
                Length = (Size / sizeof(WCHAR));

                if (Err != ERROR_SUCCESS)
                {
                    if (Err == ERROR_MORE_DATA)
                    {
                        ERR("MultiSzFromSearchControl: ERROR_INSUFFICIENT_BUFFER\n");
                        Err = ERROR_INSUFFICIENT_BUFFER;
                    }
                    else
                    {
                        ERR("MultiSzFromSearchControl: Err %X\n", Err);
                        IsNoDevicePath = TRUE;
                    }

                    goto Finish;
                }

                if (Length >= ListLength)
                {
                    ERR("MultiSzFromSearchControl: ERROR_INSUFFICIENT_BUFFER\n");
                    Err = ERROR_INSUFFICIENT_BUFFER;
                    Length++;
                    goto Finish;
                }

                if (RegType != REG_SZ && RegType != REG_EXPAND_SZ)
                {
                    ERR("MultiSzFromSearchControl: RegType %X\n", RegType);
                    IsNoDevicePath = TRUE;
                    goto Finish;
                }

                Count = DelimStringToMultiSz(SearchPath, Length, ';');

                TempPath = MyMalloc((Count * 520) + sizeof(WCHAR));//MyDebugMalloc
                if (!TempPath)
                {
                    ERR("MultiSzFromSearchControl: ERROR_INSUFFICIENT_BUFFER\n");
                    Err = ERROR_NOT_ENOUGH_MEMORY;
                    goto Finish;
                }

                Length = 0;

                for (Path1 = SearchPath; *Path1; Path1 += (lstrlenW(Path1) + 1))
                {
                    if (RegType == REG_EXPAND_SZ)
                    {
                        Length += ExpandEnvironmentStringsW(Path1, &TempPath[Length], 260);
                    }
                    else
                    {
                        lstrcpyW(&TempPath[Length], Path1);
                        Length += (lstrlenW(Path1) + 1);
                    }

                    if (*CharPrevW(TempPath, &TempPath[Length - 1]) == '\\')
                    {
                        TempPath[Length - 2] = 0;
                        Length--;
                    }
                }

                TempPath[Length] = 0;
                Length++;

                if (Length <= ListLength)
                {
                    CopyMemory(SearchPath, TempPath, (Length * sizeof(WCHAR)));
                }
                else
                {
                    ERR("MultiSzFromSearchControl: ERROR_INSUFFICIENT_BUFFER\n");
                    Err = ERROR_INSUFFICIENT_BUFFER;
                }

                MyFree(TempPath);//pSetupFree
                TempPath = NULL;
Finish: ;
            }
            _SEH2_EXCEPT(EXCEPTION_EXECUTE_HANDLER)
            {
                IsNoDevicePath = TRUE;

                if (TempPath)
                    MyFree(TempPath);//pSetupFree
            }
            _SEH2_END;

            RegCloseKey(Key);
        }
    }

    if (IsNoDevicePath)
    {
        Length = (lstrlenW(InfDirectory) + 2);

        if (Length > ListLength)
        {
            ERR("MultiSzFromSearchControl: ERROR_INSUFFICIENT_BUFFER\n");
            Err = ERROR_INSUFFICIENT_BUFFER;
        }
        else
        {
            Err = ERROR_SUCCESS;
            CopyMemory(SearchPath, InfDirectory, ((Length - 1) * sizeof(WCHAR)));
            SearchPath[Length - 1] = 0;
        }

        goto Exit;
    }

    if (Err != ERROR_SUCCESS)
    {
        ERR("MultiSzFromSearchControl: Err %X\n", Err);
        goto Exit;
    }

    if (SearchControl == INFINFO_INF_PATH_LIST_SEARCH)
    {
        goto Exit;
    }

    switch (SearchControl)
    {
        case INFINFO_DEFAULT_SEARCH:
            Path1 = InfDirectory;
            Path2 = SystemDirectory;
            break;

        case INFINFO_REVERSE_DEFAULT_SEARCH:
            Path1 = SystemDirectory;
            Path2 = InfDirectory;
            break;

        default:
            ERR("MultiSzFromSearchControl: FIXME\n");
            ASSERT(0);
            return ERROR_INVALID_PARAMETER;
    }

    Length1 = (lstrlenW(Path1) + 1);
    Length2 = (lstrlenW(Path2) + 1);

    Length = (Length1 + Length2 + 1);
    if (Length > ListLength)
    {
        ERR("MultiSzFromSearchControl: ERROR_INSUFFICIENT_BUFFER\n");
        Err = ERROR_INSUFFICIENT_BUFFER;
        goto Exit;
    }

    CopyMemory(SearchPath, Path1, Length1 * sizeof(WCHAR));
    CopyMemory(&SearchPath[Length1], Path2, Length2 * sizeof(WCHAR));

    SearchPath[Length - 1] = 0;
    ERR("MultiSzFromSearchControl: '%S' (%d)\n", SearchPath, Length);

Exit:

    if (Err == ERROR_SUCCESS || Err == ERROR_INSUFFICIENT_BUFFER)
    {
        if (OutSize)
            *OutSize = Length;
    }
    else
    {
        ERR("MultiSzFromSearchControl: Err %X\n", Err);
    }

    ERR("MultiSzFromSearchControl: [%X] '%S' (%d) Err %X\n", SearchControl, SearchPath, ListLength, Err);

    return Err;
}

PCWSTR AllocAndReturnDriverSearchList(DWORD SearchControl)
{
    PCWSTR NewSearchList;
    PCWSTR SearchList;
    DWORD ListLength = 260;
    DWORD AllocSize;
    DWORD Err;

    ERR("AllocAndReturnDriverSearchList: %X\n", SearchControl);

    while (TRUE)
    {
        AllocSize = ((ListLength + 2) * sizeof(WCHAR));

        SearchList = MyMalloc(AllocSize);//MyDebugMalloc
        if (!SearchList)
        {
            ERR("AllocAndReturnDriverSearchList: MyMalloc() failed (%X)\n", AllocSize);
            return NULL;
        }

        Err = MultiSzFromSearchControl(SearchControl, (PWCHAR)SearchList, ListLength, &ListLength);
        if (Err == ERROR_SUCCESS)
        {
            break;
        }

        MyFree((PVOID)SearchList);//pSetupFree

        if (Err != ERROR_INSUFFICIENT_BUFFER)
        {
            ERR("AllocAndReturnDriverSearchList: Err %X\n", Err);
            return NULL;
        }
    }

    NewSearchList = MyRealloc((PVOID)SearchList, ((ListLength + 2) * sizeof(WCHAR)));//pSetupRealloc
    if (!NewSearchList)
    {
        ERR("AllocAndReturnDriverSearchList: MyMalloc() failed (%X)\n", AllocSize);
        return SearchList;
    }

    return NewSearchList;
}

PWCHAR GetSystemSourcePath(VOID)
{
    PWCHAR Path;
    PBYTE Value;
    HKEY SubKey;
    DWORD ValueSize;
    DWORD Type;
    DWORD Err;
    WCHAR SubKeyNameBuffer[sizeof(L"Software\\Microsoft\\Windows\\CurrentVersion\\Setup")];

    //SetTrackFileAndLine();

    CopyMemory(SubKeyNameBuffer, L"Software\\Microsoft\\Windows\\CurrentVersion\\Setup", sizeof(L"Software\\Microsoft\\Windows\\CurrentVersion\\Setup"));

    Err = RegOpenKeyExW(HKEY_LOCAL_MACHINE, SubKeyNameBuffer, 0, KEY_READ, &SubKey);
    if (Err == ERROR_SUCCESS)
    {
        Err = QueryRegistryValue(SubKey, L"SourcePath", &Value, &Type, &ValueSize);//TrackedQueryRegistryValue
        ERR("CommonProcessAttach: Err %X\n", Err);
        RegCloseKey(SubKey);
    }

    if (Err == ERROR_SUCCESS && Value)
        Path = (PWCHAR)Value;
    else if (Err == ERROR_NOT_ENOUGH_MEMORY)
        Path = NULL;
    else
      #ifndef __REACTOS__
        Path = pSetupDuplicateString(L"A:\\");//TrackedDuplicateString
      #else
        Path = pSetupDuplicateString(L"C:\\");//TrackedDuplicateString
      #endif

    //ClrTrackFileAndLine();

    ERR("GetSystemSourcePath: Path '%S'\n", Path);
    return Path;
}

BOOL CommonProcessAttach(BOOL IsAttach)
{
    UINT PathSize;
    PWCHAR EndPath;
    BOOL Result;
    DWORD ix;
    WCHAR Buffer[260 + 32];//292

    ERR("CommonProcessAttach: IsAttach %X\n", IsAttach);

    Result = (IsAttach == FALSE);

    if (!IsAttach)
    {
        //DestroyMiniIconList();
        DestroyDrvSearchInProgressList();
        //DestroyDrvSignPolicyList();

        //ERR("CommonProcessAttach: FIXME\n");
        //ASSERT(0);
        if (DoneCriticalSections)
        {
            //DeleteCriticalSection(&InitMutex);
            DeleteCriticalSection(&ImageHlpMutex);
            //DeleteCriticalSection(&DelayedComponentMutex);
            //DeleteCriticalSection(&PlatformPathOverrideCritSect);
            //DeleteCriticalSection(&LogUseCountCs);
            //DeleteCriticalSection(&MruCritSect);
            //DeleteCriticalSection(&NetConnectionListCritSect);
        }

      #if 0
        if (GlobalNoDriverPromptsEventFlag)
            CloseHandle(GlobalNoDriverPromptsEventFlag);
      #endif

        ERR("CommonProcessAttach: Result %X\n", Result);
        goto Exit;
    }

    /* Attach */

    //_SEH2_TRY

    //InitializeCriticalSection(&InitMutex);
    InitializeCriticalSection(&ImageHlpMutex);
    //InitializeCriticalSection(&DelayedComponentMutex);
    //InitializeCriticalSection(&PlatformPathOverrideCritSect);
    //InitializeCriticalSection(&LogUseCountCs);
    //InitializeCriticalSection(&MruCritSect);
    //InitializeCriticalSection(&NetConnectionListCritSect);

    DoneCriticalSections = 1;

    //_SEH2_EXCEPT
    //_SEH2_END;

    //_SEH2_TRY

  #if 0
    IsWow64 = GetIsWow64();
  #endif

    GuiSetupInProgress = pGetGuiSetupInProgress();

    if (!IsInteractiveWindowStation())
    {
        GlobalSetupFlagsOverride |= 4;
        GlobalSetupFlags |= 4; // PSPGF_NONINTERACTIVE
    }

  #if 0
    if (IsNoDriverPrompts())
    {
        GlobalSetupFlagsOverride |= 0x20;
        GlobalSetupFlags |= 0x20; // PSPGF_UNATTENDED_SETUP
    }
  #endif

  #if 0
    GlobalSetupFlags |= GetEmbeddedFlags();
    Seed = GetSeed();
    pSetupInitNetConnectionList(1);
    pSetupInitPlatformPathOverrideSupport(1);
    OsLoaderRelativePath = pSetupGetOsLoaderPath();
    OsSystemPartitionRoot = pSetupGetSystemPartitionRoot();
  #endif

  #if 0
    ProcessFileName = pSetupGetProcessPath();
    if (!ProcessFileName)
    {
        goto Finish;
    }
  #endif

    PathSize = GetSystemWindowsDirectoryW(Buffer, 260);
    if (!PathSize)
    {
        goto Finish;
    }

    if (PathSize > 260)
    {
        goto Finish;
    }

    EndPath = &Buffer[PathSize];

    OsDirectory = pSetupDuplicateString(Buffer);//WindowsDirectory = TrackedDuplicateString()
    if (!OsDirectory)
    {
        goto Finish;
    }

    ERR("CommonProcessAttach: OsDirectory '%S'\n", OsDirectory);

    *EndPath = 0;

    if (!pSetupConcatenatePaths(Buffer, L"INF", 260, 0))
    {
        goto Finish;
    }

    InfDirectory = pSetupDuplicateString(Buffer);//TrackedDuplicateString
    if (!InfDirectory)
    {
        goto Finish;
    }

    ERR("CommonProcessAttach: InfDirectory '%S'\n", InfDirectory);

    *EndPath = 0;

  #if 0
    if (!pSetupConcatenatePaths(Buffer, L"SYSTEM", 260, 0))
    {
        goto Finish;
    }

    System16Directory = pSetupDuplicateString(Buffer);//TrackedDuplicateString
    if (!System16Directory)
    {
        goto Finish;
    }

    *EndPath = 0;
  #endif

  #if 0
    if (!pSetupConcatenatePaths(Buffer, L"LastGood", 260, 0))
    {
        goto Finish;
    }

    LastGoodDirectory = pSetupDuplicateString(Buffer);//TrackedDuplicateString
    if (!LastGoodDirectory)
    {
        goto Finish;
    }
  #endif

    PathSize = GetSystemDirectoryW(Buffer, 260);
    if (!PathSize)
    {
        goto Finish;
    }

    if (PathSize > 260)
    {
        goto Finish;
    }

    EndPath = &Buffer[PathSize];

    SystemDirectory = pSetupDuplicateString(Buffer);//TrackedDuplicateString
    if (!SystemDirectory)
    {
        goto Finish;
    }

    ERR("CommonProcessAttach: SystemDirectory '%S'\n", SystemDirectory);

    *EndPath = 0;

  #if 0
    if (!pSetupConcatenatePaths(Buffer, L"ReinstallBackups", 260, 0))
    {
        goto Finish;
    }

    WindowsBackupDirectory = pSetupDuplicateString(Buffer);//TrackedDuplicateString
    if (!WindowsBackupDirectory)
    {
        goto Finish;
    }

    *EndPath = 0;
  #endif

  #if 0
    if (!pSetupConcatenatePaths(Buffer, L"CONFIG", 260, 0))
    {
        goto Finish;
    }

    ConfigDirectory = pSetupDuplicateString(Buffer);//TrackedDuplicateString
    if (!ConfigDirectory)
    {
        goto Finish;
    }

    *EndPath = 0;
  #endif

    if (!pSetupConcatenatePaths(Buffer, L"DRIVERS", 260, 0))
    {
        goto Finish;
    }

    DriversDirectory = pSetupDuplicateString(Buffer);//TrackedDuplicateString
    if (!DriversDirectory)
    {
        goto Finish;
    }

    ERR("CommonProcessAttach: DriversDirectory '%S'\n", DriversDirectory);

    SystemSourcePath = GetSystemSourcePath();
    if (!SystemSourcePath)
    {
        goto Finish;
    }

  #if 0
    ServicePackSourcePath = GetServicePackSourcePath();
    ServicePackCachePath = GetServicePackCachePath();
    DriverCacheSourcePath = GetDriverCacheSourcePath();
  #endif

    InfSearchPaths = AllocAndReturnDriverSearchList(INFINFO_INF_PATH_LIST_SEARCH);
    if (!InfSearchPaths)
    {
        goto Finish;
    }

    ERR("CommonProcessAttach: InfSearchPaths '%S'\n", InfSearchPaths);

  #if 0
    if (!InitMiniIconList())
    {
        goto Finish;
    }
  #endif

    if (!InitDrvSearchInProgressList())
    {
        ERR("%s: FIXME\n", __FUNCTION__);
        ASSERT(0);
        //DestroyMiniIconList();
        goto Finish;
    }

  #if 0
    if (!InitDrvSignPolicyList())
    {
        DestroyMiniIconList();
        DestroyDrvSearchInProgressList();
        goto Finish;
    }
  #endif

    ZeroMemory(&OsVersionInfo, sizeof(OsVersionInfo));
    OsVersionInfo.dwOSVersionInfoSize = sizeof(OsVersionInfo);

    if (!GetVersionExW((LPOSVERSIONINFOW)&OsVersionInfo))
    {
        OsVersionInfo.dwOSVersionInfoSize = sizeof(OSVERSIONINFOW);

        if (!GetVersionExW((LPOSVERSIONINFOW)&OsVersionInfo))
        {
            ERR("%s: FIXME\n", __FUNCTION__);
            ASSERT(0);
            //DestroyMiniIconList();
            //DestroyDrvSearchInProgressList();
            //DestroyDrvSignPolicyList();
            goto Finish;
        }
    }

    if (OsVersionInfo.dwPlatformId == 2)
    {
        lstrcatW(pszExcludeFromSelectList[1], L".NT");
        lstrcatW(pszExcludeFromSelectList[2], L".NTx86");
        ExcludeFromSelectListUb = 3;
        ERR("CommonProcessAttach: ExcludeFromSelectListUb %X\n", ExcludeFromSelectListUb);
    }
    else
    {
        lstrcatW(pszExcludeFromSelectList[1], L".Win");
        ExcludeFromSelectListUb = 2;
        ERR("CommonProcessAttach: ExcludeFromSelectListUb %X\n", ExcludeFromSelectListUb);
    }

    for (ix = 0; ix < ExcludeFromSelectListUb; ix++)
        CharLowerW(pszExcludeFromSelectList[ix]);

    Result = TRUE;

Finish:
    //_SEH2_EXCEPT
    //_SEH2_END;

    if (Result)
    {
        ERR("CommonProcessAttach: ret TRUE\n");
        return TRUE;
    }

Exit:

  #if 0
    if (InfSearchPaths)
    {
        pSetupFree((PVOID)InfSearchPaths);
        InfSearchPaths = 0;
    }

    if (DriverCacheSourcePath)
    {
        pSetupFree((PVOID)DriverCacheSourcePath);
        DriverCacheSourcePath = 0;
    }

    if (ServicePackCachePath)
    {
        pSetupFree((PVOID)ServicePackCachePath);
        ServicePackCachePath = 0;
    }

    if (ServicePackSourcePath)
    {
        pSetupFree(ServicePackSourcePath);
        ServicePackSourcePath = 0;
    }

    if (SystemSourcePath)
    {
        pSetupFree(SystemSourcePath);
        SystemSourcePath = 0;
    }
  #endif

    if (SystemDirectory)
    {
        MyFree((PVOID)SystemDirectory);//pSetupFree
        SystemDirectory = NULL;

      #if 0
        if (WindowsBackupDirectory)
        {
            pSetupFree((PVOID)WindowsBackupDirectory);
            WindowsBackupDirectory = 0;
        }

        if (ConfigDirectory)
        {
            pSetupFree(ConfigDirectory);
            ConfigDirectory = 0;
        }
      #endif

        if (DriversDirectory)
        {
            MyFree((PVOID)DriversDirectory);//pSetupFree
            DriversDirectory = NULL;
        }
    }

    if (OsDirectory)
    {
        MyFree((PVOID)OsDirectory);//pSetupFree
        OsDirectory = NULL;

        if (InfDirectory)
        {
            MyFree((PVOID)InfDirectory);//pSetupFree
            InfDirectory = NULL;
        }

      #if 0
        if (System16Directory)
        {
            pSetupFree((PVOID)System16Directory);
            System16Directory = 0;
        }

        if (LastGoodDirectory)
            pSetupFree((PVOID)LastGoodDirectory);

        LastGoodDirectory = 0;
      #endif
    }

  #if 0
    if (ProcessFileName)
    {
        pSetupFree((PVOID)ProcessFileName);
        ProcessFileName = 0;
    }

    if (OsLoaderRelativePath)
    {
        pSetupFree((PVOID)OsLoaderRelativePath);
        OsLoaderRelativePath = 0;
    }

    if (OsSystemPartitionRoot)
    {
        pSetupFree((PVOID)OsSystemPartitionRoot);
        OsSystemPartitionRoot = 0;
    }
  #endif

    //ERR("%s: FIXME\n", __FUNCTION__);
    //ASSERT(0);
    //pSetupInitNetConnectionList(0);
    //pSetupInitPlatformPathOverrideSupport(0);

    ERR("CommonProcessAttach: ret %X\n", Result);
    return Result;
}

BOOL WINAPI ProcessAttach(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    ERR("ProcessAttach: %X, %X, %X\n", hinstDLL, fdwReason, lpvReserved);

    if (DoneCleanup)
    {
        ASSERT(!DoneCleanup);
        DoneInitialization &= ~DoneCleanup;
        DoneCleanup = 0;
    }

    ASSERT(!DoneInitialization);

    MyDllModuleHandle = hinstDLL; // hInstance

  #if 0
    TlsIndex = TlsAlloc();
    if (TlsIndex == -1)
    {
        return FALSE;
    }
  #endif

    DoneInitialization |= 1;

  #if 0
    if (!pSetupInitializeUtils())
    {
        return FALSE;
    }
  #endif

    DoneInitialization |= 2;

  #if 0
    if (!MemoryInitializeEx(1))
    {
        return FALSE;
    }
  #endif

    DoneInitialization |= 4;

  #if 0
    if (spFusionInitialize())
        DoneInitialization |= 0x10;
  #endif

  #if 0
    InitializeStubFnPtrs();
  #endif

    DoneInitialization |= 0x20;

    if (!CommonProcessAttach(TRUE))
    {
        ERR("ProcessAttach: ret FALSE\n");
        return FALSE;
    }

    DoneInitialization |= 0x40;

  #if 0
    if (!DiamondProcessAttach(1))
    {
        return FALSE;
    }
  #endif

    DoneInitialization |= 0x80;

  #if 0
    if (!InitializeContextLogging(1))
    {
        return FALSE;
    }
  #endif

    DoneInitialization |= 0x100;

  #if 0
    if (CfgmgrEntry(hinstDLL, fdwReason, lpvReserved))
        DoneInitialization |= 0x200;
  #endif

    DoneInitialization |= 0x08000000;

    return TRUE;
}

VOID WINAPI ProcessDetach(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    DWORD DoneFlags;

    ERR("ProcessDetach: fdwReason %X\n", fdwReason);

    DoneFlags = (DoneInitialization & ~DoneCleanup);
    if (!DoneFlags)
    {
        return;
    }

    if (DoneFlags & 0x8000000)
        DoneCleanup |= 0x8000000;

  #if 0
    if ((DoneInitialization & 1) && !lpvReserved)
        DestroySetupTlsData();

    if (DoneFlags & 1)
    {
        TlsFree(TlsIndex);
        TlsIndex = 0xFFFFFFFF;

        DoneCleanup |= 1;
    }
  #endif

  #if 0
    if (DoneFlags & 0x200)
    {
        CfgmgrEntry(hinstDLL, fdwReason, lpvReserved);
        DoneCleanup |= 0x200;
    }
  #endif

  #if 0
    if (DoneFlags & 0x80)
    {
        DiamondProcessAttach(0);
        DoneCleanup |= 0x80;
    }
  #endif

  #if 0
    if (DoneFlags & 0x10)
    {
        spFusionUninitialize(lpvReserved == 0);
        DoneCleanup |= 0x10;
    }
  #endif

    if (DoneFlags & 0x40)
    {
        CommonProcessAttach(FALSE);
        DoneCleanup |= 0x40;
    }

  #if 0
    if (DoneFlags & 0x20)
    {
        CleanUpStubFns();
        DoneCleanup |= 0x20;
    }
  #endif

  #if 0
    if (DoneFlags & 0x100)
    {
        InitializeContextLogging(0);
        DoneCleanup |= 0x100;
    }
  #endif

  #if 0
    if (DoneFlags & 4)
    {
        MemoryInitializeEx(0);
        DoneCleanup |= 4;
    }
  #endif

  #if 0
    if (DoneFlags & 2)
    {
        pSetupUninitializeUtils();
        DoneCleanup |= 2;
    }
  #endif
}

#endif

/***********************************************************************
 *		SetupIterateCabinetA (SETUPAPI.@)
 */
BOOL WINAPI SetupIterateCabinetA(PCSTR CabinetFile, DWORD Reserved,
                                 PSP_FILE_CALLBACK_A MsgHandler, PVOID Context)
#if !NT_API
{
  SC_HSC_A my_hsc;
  ERF erf;
  CHAR pszCabinet[MAX_PATH], pszCabPath[MAX_PATH], *p = NULL;
  DWORD fpnsize;
  BOOL ret;

  TRACE("(CabinetFile == %s, Reserved == %u, MsgHandler == ^%p, Context == ^%p)\n",
        debugstr_a(CabinetFile), Reserved, MsgHandler, Context);

  if (!LoadCABINETDll())
    return FALSE;

  if (!CabinetFile)
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  fpnsize = strlen(CabinetFile);
  if (fpnsize >= MAX_PATH) {
    SetLastError(ERROR_BAD_PATHNAME);
    return FALSE;
  }

  fpnsize = GetFullPathNameA(CabinetFile, MAX_PATH, pszCabPath, &p);
  if (fpnsize > MAX_PATH) {
    SetLastError(ERROR_BAD_PATHNAME);
    return FALSE;
  }

  if (p) {
    strcpy(pszCabinet, p);
    *p = '\0';
  } else {
    strcpy(pszCabinet, CabinetFile);
    pszCabPath[0] = '\0';
  }

  TRACE("path: %s, cabfile: %s\n", debugstr_a(pszCabPath), debugstr_a(pszCabinet));

  /* remember the cabinet name */
  strcpy(my_hsc.most_recent_cabinet_name, pszCabinet);

  my_hsc.magic = SC_HSC_A_MAGIC;
  my_hsc.msghandler = MsgHandler;
  my_hsc.context = Context;
  my_hsc.hfdi = sc_FDICreate( sc_cb_alloc, sc_cb_free, sc_cb_open, sc_cb_read,
                           sc_cb_write, sc_cb_close, sc_cb_lseek, cpuUNKNOWN, &erf );

  if (!my_hsc.hfdi) return FALSE;

  ret = sc_FDICopy(my_hsc.hfdi, pszCabinet, pszCabPath, 0, sc_FNNOTIFY_A, NULL, &my_hsc);

  sc_FDIDestroy(my_hsc.hfdi);
  return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 *		SetupIterateCabinetW (SETUPAPI.@)
 */
BOOL WINAPI SetupIterateCabinetW(PCWSTR CabinetFile, DWORD Reserved,
                                 PSP_FILE_CALLBACK_W MsgHandler, PVOID Context)
#if !NT_API
{  CHAR pszCabinet[MAX_PATH], pszCabPath[MAX_PATH];
  UINT len;
  SC_HSC_W my_hsc;
  ERF erf;
  WCHAR pszCabPathW[MAX_PATH], *p = NULL;
  DWORD fpnsize;
  BOOL ret;

  TRACE("(CabinetFile == %s, Reserved == %u, MsgHandler == ^%p, Context == ^%p)\n",
        debugstr_w(CabinetFile), Reserved, MsgHandler, Context);

  if (!LoadCABINETDll())
    return FALSE;

  if (!CabinetFile)
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
  }

  fpnsize = GetFullPathNameW(CabinetFile, MAX_PATH, pszCabPathW, &p);
  if (fpnsize > MAX_PATH) {
    SetLastError(ERROR_BAD_PATHNAME);
    return FALSE;
  }

  if (p) {
    strcpyW(my_hsc.most_recent_cabinet_name, p);
    *p = 0;
    len = WideCharToMultiByte(CP_ACP, 0, pszCabPathW, -1, pszCabPath,
				MAX_PATH, 0, 0);
    if (!len) return FALSE;
  } else {
    strcpyW(my_hsc.most_recent_cabinet_name, CabinetFile);
    pszCabPath[0] = '\0';
  }

  len = WideCharToMultiByte(CP_ACP, 0, my_hsc.most_recent_cabinet_name, -1,
				pszCabinet, MAX_PATH, 0, 0);
  if (!len) return FALSE;

  TRACE("path: %s, cabfile: %s\n",
	debugstr_a(pszCabPath), debugstr_a(pszCabinet));

  my_hsc.magic = SC_HSC_W_MAGIC;
  my_hsc.msghandler = MsgHandler;
  my_hsc.context = Context;
  my_hsc.hfdi = sc_FDICreate( sc_cb_alloc, sc_cb_free, sc_cb_open, sc_cb_read,
                              sc_cb_write, sc_cb_close, sc_cb_lseek, cpuUNKNOWN, &erf );

  if (!my_hsc.hfdi) return FALSE;

  ret = sc_FDICopy(my_hsc.hfdi, pszCabinet, pszCabPath, 0, sc_FNNOTIFY_W, NULL, &my_hsc);

  sc_FDIDestroy(my_hsc.hfdi);
  return ret;
}
#else
{
    ERR("%s: NOT_IMPLEMENTED\n", __FUNCTION__);
    ASSERT(0);
    return 0;
}
#endif

/***********************************************************************
 * DllMain
 *
 * PARAMS
 *     hinstDLL    [I] handle to the DLL's instance
 *     fdwReason   [I]
 *     lpvReserved [I] reserved, must be NULL
 *
 * RETURNS
 *     Success: TRUE
 *     Failure: FALSE
 */
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
#if !NT_API
{
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hinstDLL);
        OsVersionInfo.dwOSVersionInfoSize = sizeof(OsVersionInfo);
        if (!GetVersionExW((POSVERSIONINFOW)&OsVersionInfo))
            return FALSE;
        hInstance = (HINSTANCE)hinstDLL;
        break;
    case DLL_PROCESS_DETACH:
        if (lpvReserved) break;
        SetupCloseLog();
        if (CABINET_hInstance) FreeLibrary(CABINET_hInstance);
        break;
    }

    return TRUE;
}
#else
{
    BOOL Result = TRUE;

    InInitialization = TRUE;

    if (fdwReason == DLL_PROCESS_ATTACH)
    {
        ERR("DllMain: DLL_PROCESS_ATTACH\n");

        Result = ProcessAttach(hinstDLL, 1, lpvReserved);
        if (!Result)
        {
            ERR("DllMain: Result is FALSE\n");
            ProcessDetach(hinstDLL, 3, 0);
        }
    }
    else if (fdwReason == DLL_PROCESS_DETACH)
    {
        ERR("DllMain: DLL_PROCESS_DETACH\n");
        ProcessDetach(hinstDLL, 0, lpvReserved);
    }
    else if (fdwReason == DLL_THREAD_DETACH)
    {
        ERR("DllMain: FIXME ThreadTlsInitialize(0)\n");
        //ThreadTlsInitialize(0);
    }
    else
    {
        ERR("DllMain: fdwReason %X\n", fdwReason);
    }

    InInitialization = FALSE;

    return Result;
}
#endif

/* EOF */
