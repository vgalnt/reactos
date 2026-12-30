/*
 * Copyright 2001 Andreas Mohr
 * Copyright 2005-2006 Hervé Poussineau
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

#ifndef __SETUPAPI_PRIVATE_H
#define __SETUPAPI_PRIVATE_H

/* INCLUDES ******************************************************************/

#include <wchar.h>

#define WIN32_NO_STATUS
#define _INC_WINDOWS
#define COM_NO_WINDOWS_H

#define COBJMACROS

#include <windef.h>
#include <winbase.h>
#include <winuser.h>
#include <wingdi.h>
#include <winreg.h>
#include <winspool.h>
#include <wincon.h>

#include <commdlg.h>

#include <objbase.h>
#include <cfgmgr32.h>
#include <regstr.h>
#include <sddl.h>
#include <setupapi.h>
#include <softpub.h>
#include <mscat.h>
#include <lzexpand.h>
#include <shlobj.h>
#include <wine/unicode.h>
#define NTOS_MODE_USER
#include <ndk/rtlfuncs.h>

#include <wine/debug.h>
WINE_DEFAULT_DEBUG_CHANNEL(setupapi);

#ifdef __REACTOS__
  #undef __WINESRC__
#endif

#include "resource.h"

/* TYPES *********************************************************************/

#define NT_API    1 // Enabling maximum compatibility NT 5.1

#if !NT_API

#define SETUP_DEVICE_INFO_SET_MAGIC 0xd00ff057
#define SETUP_CLASS_IMAGE_LIST_MAGIC 0xd00ff058

#define CMP_MAGIC  0x01234567

typedef DWORD
(CALLBACK* CLASS_INSTALL_PROC) (
    IN DI_FUNCTION InstallFunction,
    IN HDEVINFO DeviceInfoSet,
    IN PSP_DEVINFO_DATA DeviceInfoData OPTIONAL);
typedef BOOL
(WINAPI* DEFAULT_CLASS_INSTALL_PROC) (
    IN HDEVINFO DeviceInfoSet,
    IN OUT PSP_DEVINFO_DATA DeviceInfoData);
typedef DWORD
(CALLBACK* COINSTALLER_PROC) (
    IN DI_FUNCTION InstallFunction,
    IN HDEVINFO DeviceInfoSet,
    IN PSP_DEVINFO_DATA DeviceInfoData OPTIONAL,
    IN OUT PCOINSTALLER_CONTEXT_DATA Context);

struct DeviceInterface /* Element of DeviceInfo.InterfaceListHead */
{
    LIST_ENTRY ListEntry;

    /* Link to is parent device */
    struct DeviceInfo *DeviceInfo;
    GUID InterfaceClassGuid;

    /* SPINT_ACTIVE : the interface is active/enabled
     * SPINT_DEFAULT: the interface is the default interface for the device class
     * SPINT_REMOVED: the interface is removed
     */
    DWORD Flags;

    /* Contains the symbolic link of this interface, for example
     * \\?\ACPI#PNP0501#4&2658d0a0&0#{GUID} */
    WCHAR SymbolicLink[ANYSIZE_ARRAY];
};

/* We don't want to open the .inf file to read only one information in it, so keep a handle to it once it
 * has been already loaded once. Keep also a reference counter */
struct InfFileDetails
{
    /* Handle to the .inf file */
    HINF hInf;
    /* Reference count to this object. Once it raises 0, the .inf file is
     * automatically closed and this memory structure is deleted */
    LONG References;

    /* Contains the directory name of the .inf file.
     * Points into szData at then end of the structure */
    PCWSTR DirectoryName;
    /* Contains the .inf file name (without directory name).
     * Points into szData at then end of the structure */
    PCWSTR FileName;

    /* Variable size array (contains data for DirectoryName and FileName) */
    WCHAR szData[ANYSIZE_ARRAY];
};

struct DriverInfoElement /* Element of DeviceInfoSet.DriverListHead and DeviceInfo.DriverListHead */
{
    LIST_ENTRY ListEntry;

    SP_DRVINSTALL_PARAMS Params;
    ULARGE_INTEGER DriverDate;
    SP_DRVINFO_DATA_V2_W Info;
    SP_DRVINFO_DETAIL_DATA_W Details;
    GUID ClassGuid;
    LPWSTR MatchingId;
    struct InfFileDetails *InfFileDetails;
};

struct ClassInstallParams
{
    PSP_PROPCHANGE_PARAMS PropChangeParams;
    PSP_ADDPROPERTYPAGE_DATA AddPropertyPageData;
};

struct DeviceInfo /* Element of DeviceInfoSet.ListHead */
{
    LIST_ENTRY ListEntry;
    /* Used when dealing with CM_* functions */
    DEVINST dnDevInst;

    /* Link to parent DeviceInfoSet */
    struct DeviceInfoSet *set;

    /* Reserved Field of SP_DEVINSTALL_PARAMS_W structure
     * points to a struct DriverInfoElement */
    SP_DEVINSTALL_PARAMS_W InstallParams;

    /* Information about devnode:
     * - instanceId:
     *       "Root\*PNP0501" for example.
     *       It doesn't contain the unique ID for the device
     *       (points into the Data field at the end of the structure)
     *       WARNING: no NULL char exist between instanceId and UniqueId
     *       in Data field!
     * - UniqueId
     *       "5&1be2108e&0" or "0000"
     *       If DICD_GENERATE_ID is specified in creation flags,
     *       this unique ID is autogenerated using 4 digits, base 10
     *       (points into the Data field at the end of the structure)
     * - DeviceDescription
     *       String which identifies the device. Can be NULL. If not NULL,
     *       points into the Data field at the end of the structure
     * - ClassGuid
     *       Identifies the class of this device. It is GUID_NULL if the
     *       device has not been installed
     * - CreationFlags
     *       Is a combination of:
     *       - DICD_GENERATE_ID
     *              the unique ID needs to be generated
     *       - DICD_INHERIT_CLASSDRVS
     *              inherit driver of the device info set (== same pointer)
     */
    PCWSTR instanceId;
    PCWSTR UniqueId;
    PCWSTR DeviceDescription;
    GUID ClassGuid;
    DWORD CreationFlags;

    /* If CreationFlags contains DICD_INHERIT_CLASSDRVS, this list is invalid */
    /* If the driver is not searched/detected, this list is empty */
    LIST_ENTRY DriverListHead; /* List of struct DriverInfoElement */

    /* List of interfaces implemented by this device */
    LIST_ENTRY InterfaceListHead; /* List of struct DeviceInterface */

    /* Used by SetupDiGetClassInstallParamsW/SetupDiSetClassInstallParamsW */
    struct ClassInstallParams ClassInstallParams;

    /* Device property page provider data */
    HMODULE hmodDevicePropPageProvider;
    PVOID pDevicePropPageProvider;

    HMODULE ClassInstallerLibrary;
    CLASS_INSTALL_PROC ClassInstaller;
    LIST_ENTRY ClassCoInstallersListHead;
    LIST_ENTRY DeviceCoInstallersListHead;
    LONG CoInstallerCount;
    ULONG Context;

    /* Variable size array (contains data for instanceId, UniqueId, DeviceDescription) */
    WCHAR Data[ANYSIZE_ARRAY];
};

struct DeviceInfoSet /* HDEVINFO */
{
    DWORD magic; /* SETUP_DEVICE_INFO_SET_MAGIC */
    /* If != GUID_NULL, only devices of this class can be in the device info set */
    GUID ClassGuid;
    /* Local or distant HKEY_LOCAL_MACHINE registry key */
    HKEY HKLM;
    /* Used when dealing with CM_* functions */
    HMACHINE hMachine;

    /* Reserved Field points to a struct DriverInfoElement */
    SP_DEVINSTALL_PARAMS_W InstallParams;

    /* List of struct DriverInfoElement (if no driver has been
     * searched/detected, this list is empty) */
    LIST_ENTRY DriverListHead;

    /* List of struct DeviceInfo */
    LIST_ENTRY ListHead;
    struct DeviceInfo *SelectedDevice;

    /* Used by SetupDiGetClassInstallParamsW/SetupDiSetClassInstallParamsW */
    struct ClassInstallParams ClassInstallParams;

    /* Class property page provider data */
    HMODULE hmodClassPropPageProvider;
    PVOID pClassPropPageProvider;

    /* Contains the name of the remote computer ('\\COMPUTERNAME' for example),
     * or NULL if related to local machine. Points into szData field at the
     * end of the structure */
    PCWSTR MachineName;

    HMODULE ClassInstallerLibrary;
    CLASS_INSTALL_PROC ClassInstaller;
    LIST_ENTRY ClassCoInstallersListHead;
    LIST_ENTRY DeviceCoInstallersListHead;
    LONG CoInstallerCount;
    ULONG Context;

    /* Variable size array (contains data for MachineName) */
    WCHAR szData[ANYSIZE_ARRAY];
};

struct ClassImageList
{
    DWORD magic; /* SETUP_CLASS_IMAGE_LIST_MAGIC */

    /* Number of GUIDs contained in Guids and IconIndexes arrays */
    DWORD NumberOfGuids;
    /* Array of GUIDs associated to icons of the image list. Its size
     * is NumberOfGuids and is pointing after the end this structure */
    GUID* Guids;
    /* Array of corresponding icons index in the image list. Its size
     * is NumberOfGuids and is pointing after the end this structure */
    INT* IconIndexes;
};

struct FileLog /* HSPFILELOG */
{
    DWORD ReadOnly;
    DWORD SystemLog;
    LPWSTR LogName;
};

extern HINSTANCE hInstance;
extern OSVERSIONINFOEXW OsVersionInfo;

/*
 * See: https://msdn.microsoft.com/en-us/library/bb432397(v=vs.85).aspx
 * for more information.
 */
extern DWORD GlobalSetupFlags;
#define PSPGF_NO_BACKUP         0x0002
#define PSPGF_NONINTERACTIVE    0x0004

#define RC_STRING_MAX_SIZE 256

#define REG_INSTALLEDFILES "System\\CurrentControlSet\\Control\\InstalledFiles"
#define REGPART_RENAME "\\Rename"
#define REG_VERSIONCONFLICT "Software\\Microsoft\\VersionConflictManager"

inline static WCHAR *strdupAtoW( const char *str )
{
    WCHAR *ret = NULL;
    if (str)
    {
        DWORD len = MultiByteToWideChar( CP_ACP, 0, str, -1, NULL, 0 );
        if ((ret = HeapAlloc( GetProcessHeap(), 0, len * sizeof(WCHAR) )))
            MultiByteToWideChar( CP_ACP, 0, str, -1, ret, len );
    }
    return ret;
}

/* string substitutions */

struct inf_file;
extern const WCHAR *DIRID_get_string( int dirid );
extern const WCHAR *PARSER_get_inf_filename( HINF hinf ) DECLSPEC_HIDDEN;
extern WCHAR *PARSER_get_src_root( HINF hinf ) DECLSPEC_HIDDEN;
extern WCHAR *PARSER_get_dest_dir( INFCONTEXT *context ) DECLSPEC_HIDDEN;

/* support for Ascii queue callback functions */

struct callback_WtoA_context
{
    void               *orig_context;
    PSP_FILE_CALLBACK_A orig_handler;
};

UINT CALLBACK QUEUE_callback_WtoA( void *context, UINT notification, UINT_PTR, UINT_PTR );

/* from msvcrt/sys/stat.h */
#define _S_IWRITE 0x0080
#define _S_IREAD  0x0100

#else

#ifndef Add2Ptr
  #define Add2Ptr(P,I) ((PVOID)((PUCHAR)(P) + (I)))
#endif

/* See the description of the pSetupSetGlobalFlags() function
   https://msdn.microsoft.com/en-us/library/bb432397(v=vs.85).aspx for more information.
*/
#define PSPGF_NO_BACKUP         0x0002
#define PSPGF_NONINTERACTIVE    0x0004
#define PSPGF_UNATTENDED_SETUP  0x0020

#define INF_ALIGNMENT    8
#define INF_ALIGN(size)  ALIGN_UP_BY(size, INF_ALIGNMENT)

typedef struct _PRIVATE_RESOURCE
{
    HANDLE Event;
    HANDLE Mutex;
} PRIVATE_RESOURCE, *PPRIVATE_RESOURCE;

typedef struct _DRV_SEARCH_DATA
{
    struct _DRV_SEARCH_DATA* Next;
    HDEVINFO DeviceInfoSet;
    BOOL IsWait;
    HANDLE Event;
} DRV_SEARCH_DATA, *PDRV_SEARCH_DATA;

typedef struct _STRING_ENTRY
{
    LONG OffsetToNext;
    WCHAR StringBuffer[1];
} STRING_ENTRY, *PSTRING_ENTRY;

typedef struct _STRING_TABLE
{
    PVOID DataBlock;
    DWORD CurrentDataSize;
    DWORD MaxDataBlockSize;
    PRIVATE_RESOURCE PrivateResource;
    DWORD ExtraDataSize;
    LCID Locale;
} STRING_TABLE, *PSTRING_TABLE;

typedef struct _VERSION_NODE
{
    FILETIME FileTime;
    DWORD FilenameSize;
    PWCHAR DataBlock;
    DWORD DataSize;
    WORD DatumCount;
    WCHAR Filename[260];
} VERSION_NODE, *PVERSION_NODE;

typedef struct _INF_LINE
{
    WORD NumberOfValues;
    WORD Flags;
    DWORD OffsetToValueBlock;
} INF_LINE, *PINF_LINE;

typedef struct _INF_SECTION
{
    LONG Id;
    DWORD LinesInSection;
    DWORD OffsetToLineBlock;
} INF_SECTION, *PINF_SECTION;

typedef struct _STRINGSUBST_NODE
{
    DWORD OffsetToValue;
    LONG Id;
    BOOL IsNotIgnoreCase;
} STRINGSUBST_NODE, *PSTRINGSUBST_NODE;

typedef struct _USER_DIRID
{
    DWORD DirId;
    WCHAR DirectoryId[260];
} USER_DIRID, *PUSER_DIRID;

typedef struct _USER_DIRID_LIST
{
    PUSER_DIRID Head;
    DWORD Count;
} USER_DIRID_LIST, *PUSER_DIRID_LIST;

typedef struct _INF_FILE
{
    DWORD Tag;
    HANDLE File;
    HANDLE MapFile;
    PVOID FileViewBase;
    PSTRING_TABLE StringTable;
    DWORD SectionCount;
    PINF_SECTION SectionBlock;
    PINF_LINE LineBlock;
    PDWORD ValueBlock; // 64 bit?
    VERSION_NODE VersionBlock;
    BOOL HasStrings;
    PWSTR OsLoaderPath;
    DWORD MediaType;
    PWCHAR SourcePath;
    PWCHAR OriginalInfName;
    PSTRINGSUBST_NODE SubstListHead;
    WORD SubstValueCount;
    WORD InfStyle;
    DWORD SectionBlockSize;
    DWORD LineBlockSize;
    DWORD ValueBlockSize;
    DWORD Locale;
    USER_DIRID_LIST UserDirIdList;
    PRIVATE_RESOURCE PrivateResource;
    PVOID LogContext;
    DWORD Flags;
    struct _INF_FILE* Prev;
    struct _INF_FILE* Next;
} INF_FILE, *PINF_FILE;

typedef struct _PNF_HEADER
{
    WORD Ver;
    WORD InfStyle;
    DWORD Flags;
    DWORD OffsetToSubstList;
    WORD SubstValueCount;
    WORD DatumCount;
    DWORD InfVersionDataSize;
    DWORD OffsetToVersionDataBlock;
    FILETIME FileTime;
    DWORD OffsetToStringTableDataBlock;
    DWORD StringTableBlockSize;
    DWORD SectionCount;
    DWORD OffsetToSectionBlock;
    DWORD InfSectionBlockSize;
    DWORD OffsetToLineBlock;
    DWORD InfLineBlockSize;
    DWORD OffsetToValueBlock;
    DWORD InfValueBlockSize;
    DWORD OffsetToOsPath;
    DWORD OsLoaderPathLen;
    WORD HashArraySize;
    WORD Locale;
    DWORD SourcePathLen;
    DWORD OriginalInfNameLen;
} PNF_HEADER, *PPNF_HEADER;

typedef struct _READ_TEXT_FILE_CONTEXT
{
    PWCHAR Buffer;
    DWORD CharCount;
    HANDLE File;
    HANDLE Mapping;
    PVOID FileViewBase;
} READ_TEXT_FILE_CONTEXT, *PREAD_TEXT_FILE_CONTEXT;

typedef struct _PREPROCESS_INF_DATA
{
    PWCHAR StringsSection;
    PWCHAR StringsSectionEnd;
    DWORD StringsSectionLine;
    DWORD StringsSectionEndLine;
} PREPROCESS_INF_DATA, *PPREPROCESS_INF_DATA;

typedef struct _INF_PARSE_DATA
{
    PWCHAR SectionEnd;
    UINT ErrorLineNumber;
    DWORD LineBlockCount;
    DWORD ValueBlockCount;
    DWORD SectionCount;
    DWORD LineCount;
    DWORD ValueCount;
    BOOL IsSection;
    PINF_FILE Inf;
    BOOL IsVolatileDirIds;
    PWCHAR InfPath;
    PWCHAR OsLoaderPath;
    WCHAR Buffer[0x1001];
} INF_PARSE_DATA, *PINF_PARSE_DATA;

typedef struct _SP_QUEUE_NODE
{
    struct _SP_QUEUE_NODE* Next;
    DWORD Unknown;
    LONG SourceRootPathId;
    LONG SourcePathId;
    LONG SourceFileNameId;
    LONG TargetPathId;
    LONG TargetFileNameId;
    LONG SecurityInfoId;
    struct _SOURCE_MEDIA_INFO* SourceMediaInfo;
    DWORD StyleFlags;
    DWORD InternalFlags;
    PVOID CatalogNode;
} SP_QUEUE_NODE, *PSP_QUEUE_NODE;

typedef struct _SOURCE_MEDIA_INFO
{
    struct _SOURCE_MEDIA_INFO* Next;
    LONG DescriptionId;
    LONG Description2Id;
    LONG TagFileId;
    LONG TagOrCabFileNameId;
    LONG RootPathId;
    PSP_QUEUE_NODE CopyQueue;
    DWORD NodeCount;
    DWORD Flags;
} SOURCE_MEDIA_INFO, *PSOURCE_MEDIA_INFO;

typedef struct _TARGET_INFO
{
    LONG PathId;
    LONG DirId;
    LONG FileNameId;
    LONG Unknown1;
    LONG Unknown2;
    LONG Unknown3;
    LONG Unknown4;
    DWORD InternalFlags;
} TARGET_INFO, *PTARGET_INFO;

typedef struct _SP_FILE_QUEUE
{
    PSP_QUEUE_NODE BackupHead;
    PSP_QUEUE_NODE DeleteHead;
    PSP_QUEUE_NODE RenameHead;
    UINT CopyNodeCount;
    UINT DeleteCounter;
    UINT RenameCounter;
    UINT BackupCounter;
    PSOURCE_MEDIA_INFO SourceMediaInfoHead;
    DWORD SourceMediaInfoCounter;
    PVOID CatalogNode;
    DWORD DriverSigningPolicy;
    LONG DescriptionNameId;
    SP_ALTPLATFORM_INFO_V2 AltPlatformInfo;
    PSP_ALTPLATFORM_INFO_V2 ValidationPlatform;
    PSTRING_TABLE StringTable;
    LONG LockRefCount;
    DWORD QueueFlags;
    PSTRING_TABLE TargetStringTable;
    DWORD Tag;
    PVOID LogContext;
    HCATADMIN CatAdmin;
    PVOID Hsbg;
} SP_FILE_QUEUE, *PSP_FILE_QUEUE;

typedef struct _SP_SERVICE_ENTRY
{
    struct _SP_SERVICE_ENTRY* Next;
    WCHAR ServiceName[256];
    BOOL IsEventLog;
    WCHAR EventLogType[256];
    WCHAR EventName[256];
    DWORD Unknown;
} SP_SERVICE_ENTRY, *PSP_SERVICE_ENTRY;

typedef struct _COINSTALLER_ENTRY
{
    HMODULE Module;
    FARPROC ProcAddress;
    HANDLE ActCtx;
} COINSTALLER_ENTRY, *PCOINSTALLER_ENTRY;

typedef struct _INSTALL_PARAM_BLOCK
{
    DWORD Flags;
    DWORD FlagsEx;
    HWND hwndParent;
    PVOID InstallMsgHandler;
    PVOID InstallMsgHandlerContext;
    BOOL IsUnicodeHandler;
    HSPFILEQ UserFileQ;
    DWORD ClassInstallReserved;
    LONG DrvPathStringId;
    HMODULE Module;
    FARPROC ProcAddress;
    HANDLE ActCtx;
    LONG CoInstallerCount;
    PCOINSTALLER_ENTRY CoInstallerList;
    PVOID LogContext;
} INSTALL_PARAM_BLOCK, *PINSTALL_PARAM_BLOCK;

typedef struct _DRIVER_NODE
{
    struct _DRIVER_NODE* Next;
    DWORD Rank;
    FILETIME InfDate;
    LONG DrvDescriptionNameId;
    LONG DevDescriptionNameId;
    LONG DevDescriptionDisplayNameId;
    LONG ProviderNameId;
    LONG ProviderDisplayNameId;
    LONG MfgNameId;
    LONG MfgDisplayNameId;
    LONG InfFileNameId;
    LONG InfSectionNameId;
    LONG Unknown1;
    LONG DeviceId;
    DWORD NumCompatIds;
    PLONG CompatIdList;
    LONG MatchingDeviceId;
    DWORD Flags;
    DWORD_PTR PrivateData;
    LONG GuidTableId;
    FILETIME DriverDate;
    DWORD Unknown2;
    DWORDLONG DriverVersion;
} DRIVER_NODE, *PDRIVER_NODE;

typedef struct _DRV_LIST_OBJECT
{
    struct _DRV_LIST_OBJECT* Next;
    DWORD RefCount;
    DWORD Flags;
    DWORD FlagsEx;
    LONG DrvPathStringId;
    GUID ClassGuid;
    PDRIVER_NODE DriverListHead;
} DRV_LIST_OBJECT, *PDRV_LIST_OBJECT;

typedef struct _INTERFACE_CLASS_NODE
{
    struct _INTERFACE_CLASS_NODE* Next;
    LONG DeviceIfStringId;
    DWORD GuidTableIndex;
    DWORD Flags;
    struct _DEV_INFO* DevInfo;
} INTERFACE_CLASS_NODE, *PINTERFACE_CLASS_NODE;

typedef struct _INTERFACE_CLASS_LIST
{
    DWORD GuidTableIndex;
    PINTERFACE_CLASS_NODE Node;
    DWORD Unknown1;
    DWORD Unknown2;
} INTERFACE_CLASS_LIST, *PINTERFACE_CLASS_LIST;

typedef struct _DEV_INFO
{
    struct _DEV_INFO_SET* DevInfoSet;
    struct _DEV_INFO* Next;
    DEVINST DevInst;
    GUID ClassGuid;
    DWORD Flags;//DiElemFlags
    DWORD ClassDriverCount;
    PDRIVER_NODE ClassDriverHead;
    PDRIVER_NODE ClassDriverTail;
    PDRIVER_NODE ClassDriverEnumHint;
    DWORD ClassDriverEnumHintIndex;
    DWORD CompatDriverCount;
    PDRIVER_NODE CompatDriverHead;
    PDRIVER_NODE CompatDriverTail;
    PDRIVER_NODE CompatDriverEnumHint;
    DWORD CompatDriverEnumHintIndex;
    PDRIVER_NODE SelectedDriverNode;
    DWORD SelectedDriverType;
    INSTALL_PARAM_BLOCK InstallParamBlock;
    LONG DeviceDescription;
    LONG DeviceDescription2;
    PINTERFACE_CLASS_LIST InterfaceClassList;
    DWORD InterfaceClassCount;
} DEV_INFO, *PDEV_INFO;

typedef struct _REG_MOD_CONTEXT
{
    DWORD Flags;
    HKEY Key;
    LPGUID ClassGuid;
    HMACHINE Machine;
    DEVINST DevInst;
} REG_MOD_CONTEXT, *PREG_MOD_CONTEXT;

typedef struct _MACHINE_INFO
{
    PSTRING_TABLE StringTable;
    RPC_BINDING_HANDLE BindingHandle;
    DWORD Unknown;
    DWORD Tag;
    WCHAR szMachineName[SP_MAX_MACHINENAME_LENGTH];
} MACHINE_INFO, *PMACHINE_INFO;

typedef struct _SP_FILE_COPY_PARAMSEX
{
    DWORD cbSize;
    HSPFILEQ QueueHandle;
    PCWSTR SourceRootPath;
    PCWSTR SourcePath;
    PCWSTR SourceFilename;
    PCWSTR SourceDescription;
    PCWSTR SourceTagfile;
    PCWSTR TargetDirectory;
    PCWSTR TargetFilename;
    DWORD CopyStyle;
    HINF InfHandle;
    PWCHAR SecurityInfo;
    DWORD Flags;
    BOOL IsActiveFlags;
    PCWSTR CacheName;
} SP_FILE_COPY_PARAMSEX, *PSP_FILE_COPY_PARAMSEX;

#endif

/* FUNCTIONS *****************************************************************/

/* devinst.c */

#if !NT_API

BOOL
CreateDeviceInfo(
    IN struct DeviceInfoSet *list,
    IN LPCWSTR InstancePath,
    IN LPCGUID pClassGuid,
    OUT struct DeviceInfo **pDeviceInfo);

LONG
SETUP_CreateDevicesList(
    IN OUT struct DeviceInfoSet *list,
    IN PCWSTR MachineName OPTIONAL,
    IN CONST GUID *Class OPTIONAL,
    IN PCWSTR Enumerator OPTIONAL);

HKEY SETUPDI_CreateDevKey(HKEY RootKey, struct DeviceInfo *devInfo, REGSAM samDesired);
HKEY SETUPDI_CreateDrvKey(HKEY RootKey, struct DeviceInfo *devInfo, UUID *ClassGuid, REGSAM samDesired);
HKEY SETUPDI_OpenDevKey(HKEY RootKey, struct DeviceInfo *devInfo, REGSAM samDesired);
HKEY SETUPDI_OpenDrvKey(HKEY RootKey, struct DeviceInfo *devInfo, REGSAM samDesired);

#else
#endif

/* driver.c */

#if !NT_API

struct InfFileDetails *
CreateInfFileDetails(
    IN LPCWSTR FullInfFileName);

VOID
DereferenceInfFile(struct InfFileDetails* infFile);

BOOL
DestroyDriverInfoElement(struct DriverInfoElement* driverInfo);

#else
#endif

/* install.c */

#if !NT_API

BOOL
GetStringField( PINFCONTEXT context, DWORD index, PWSTR *value);

#else

DWORD WINAPI 
pSetupInstallFiles(PINF_FILE InfFile, PINF_FILE LayoutInfFile, PCWSTR InstallSection, PCWSTR SourceRootPath, PSP_FILE_CALLBACK_W MsgHandler,
                   PVOID Context, DWORD CopyStyle, HWND Owner, HSPFILEQ FileQ, BOOL IsUnicode);
BOOL WINAPI
_SetupInstallFromInfSection(HWND Owner, HINF InfHandle, PCWSTR SectionName, DWORD Flags, HKEY RelativeKeyRoot, PCWSTR SourceRootPath,
                            DWORD CopyFlags, PSP_FILE_CALLBACK_W MsgHandler, PVOID Context, HDEVINFO DeviceInfoSet,
                            PSP_DEVINFO_DATA DeviceInfoData, BOOL IsUnicodeHandler, PREG_MOD_CONTEXT RegModContext);
DWORD WINAPI
InstallNtService(PDEV_INFO DevInfo, HINF InInfHandle, PCWSTR InfFileName, PCWSTR SectionName,
                 PSP_SERVICE_ENTRY* OutServiceList, DWORD Flags, BOOL* OutIsNullSerice);

#endif

/* interface.c */

#if !NT_API

BOOL
DestroyDeviceInterface(
    struct DeviceInterface* deviceInterface);

LONG
SETUP_CreateInterfaceList(
    struct DeviceInfoSet *list,
    PCWSTR MachineName,
    CONST GUID *InterfaceGuid,
    PCWSTR DeviceInstanceW /* OPTIONAL */,
    BOOL OnlyPresentInterfaces);

#else
#endif

/* misc.c */

#if !NT_API

DWORD
GetFunctionPointer(
    IN PWSTR InstallerName,
    OUT HMODULE* ModulePointer,
    OUT PVOID* FunctionPointer);

DWORD
FreeFunctionPointer(
    IN HMODULE ModulePointer,
    IN PVOID FunctionPointer);

DWORD
WINAPI
pSetupStringFromGuid(LPGUID lpGUID, PWSTR pString, DWORD dwStringLen);

DWORD WINAPI CaptureAndConvertAnsiArg(LPCSTR pSrc, LPWSTR *pDst);

VOID WINAPI MyFree(LPVOID lpMem);
LPVOID WINAPI MyMalloc(DWORD dwSize);
LPVOID WINAPI MyRealloc(LPVOID lpSrc, DWORD dwSize);
LPWSTR WINAPI DuplicateString(LPCWSTR lpSrc);
BOOL WINAPI IsUserAdmin(VOID);
LPWSTR WINAPI MultiByteToUnicode(LPCSTR lpMultiByteStr, UINT uCodePage);
LPSTR WINAPI UnicodeToMultiByte(LPCWSTR lpUnicodeStr, UINT uCodePage);
LONG WINAPI QueryRegistryValue(HKEY, PCWSTR, PBYTE*, PDWORD, PDWORD);

#else

BOOL WINAPI IsWhitespace(PCWSTR SrcStr);
BOOL BeginSynchronizedAccess(PPRIVATE_RESOURCE PrivateResource);
BOOL EndSynchronizedAccess(PPRIVATE_RESOURCE PrivateResource);
DWORD WINAPI QueryRegistryValue(HKEY Key, LPCWSTR ValueName, PBYTE *OutValue, DWORD *OutType, DWORD *OutSize);
DWORD WINAPI pSetupMapFileForRead(HANDLE File, DWORD* OutFileSize, HANDLE* OutMapping, LPVOID* OutFileViewBase);
DWORD WINAPI pSetupOpenAndMapFileForRead(LPCWSTR FileName, LPDWORD OutFileSize, LPHANDLE OutFile, LPHANDLE OutMapping, LPVOID* OutFileViewBase);
DWORD WINAPI ReadAsciiOrUnicodeTextFile(HANDLE File, PREAD_TEXT_FILE_CONTEXT ReadContext, PVOID LogContext);
VOID DestroyTextFileReadBuffer(PREAD_TEXT_FILE_CONTEXT ReadContext);

#endif

/* parser.c */

#if !NT_API

typedef BOOL (*FIND_CALLBACK)(LPCWSTR SectionName, PVOID Context);
BOOL EnumerateSectionsStartingWith(HINF hInf, LPCWSTR pStr, FIND_CALLBACK Callback, PVOID Context);

#else

BOOL WINAPI pSetupFileExists(LPCWSTR FileName, WIN32_FIND_DATAW* OutFindData);
PWCHAR WINAPI pSetupGetVersionDatum(PVERSION_NODE Node, PWCHAR FindName);
PCWSTR WINAPI pSetupGetField(PINFCONTEXT Context, DWORD FieldNumber);
BOOL WINAPI pSetupInfIsFromOemLocation(LPCWSTR InfPath, BOOL IsInfDirectory);
PWCHAR WINAPI pSetupDirectoryIdToPathEx(PWCHAR DirectoryId, DWORD* OutDirId, PWCHAR AppendPath, PWCHAR InfPath, PWCHAR* OutOsLoaderPath, BOOL* OutIsShellSpecialFolder);
PINF_SECTION WINAPI InfLocateSection(PINF_FILE InfFile, PCWSTR SectionName, DWORD* OutSectionNumber);
BOOL WINAPI InfLocateLine(PINF_FILE InfFile, PINF_SECTION InfSection, PCWSTR Key, DWORD* OutLineNumber, PINF_LINE* OutInfLine);
PWCHAR WINAPI InfGetField(PINF_FILE InfFile, PINF_LINE InfLine, DWORD FieldNumber, DWORD* OutFieldId);
PWCHAR WINAPI pSetupVolatileDirIdToPath(PWCHAR DirectoryId, DWORD DirId, PWCHAR AppendPath, PINF_FILE InfFile);

#endif

/* queue.c */

#if !NT_API
#else

BOOL WINAPI _SetupCommitFileQueue(HWND Owner, HSPFILEQ FileQ, PSP_FILE_CALLBACK_W MsgHandler, PVOID Context, BOOL IsUnicodeHandler);

#endif

/* rpc.c */
#if !NT_API
#else

BOOL WINAPI PnPGetGlobalHandles(PMACHINE_INFO hMachine, PSTRING_TABLE* OutStringTable, handle_t* OutBindingHandle);

#endif

/* setupcab.c */

#if !NT_API
#else

BOOL InitPrivateResource(PPRIVATE_RESOURCE OutRes);
BOOL DestroyPrivateResource(PPRIVATE_RESOURCE PrivateResource);
PCWSTR AllocAndReturnDriverSearchList(DWORD SearchControl);

#endif

/* stringtable.c */

#if !NT_API
#else

PSTRING_TABLE WINAPI _pSpUtilsStringTableInitialize(DWORD ExtraDataSize);
VOID WINAPI _pSpUtilsStringTableDestroy(PSTRING_TABLE StringTable);
LONG WINAPI _pSpUtilsStringTableLookUpString(PSTRING_TABLE StringTable, LPWSTR String, DWORD* OutNumChars, DWORD* OutHash, PSTRING_ENTRY* OutEntry, DWORD Flags, PVOID ExtraData, DWORD ExtraDataSize);
LONG WINAPI _pSpUtilsStringTableAddString(PSTRING_TABLE StringTable, LPWSTR InString, DWORD Flags, PVOID ExtraData, DWORD ExtraDataSize);
PWCHAR WINAPI _pSpUtilsStringTableStringFromId(PSTRING_TABLE StringTable, DWORD Id);
VOID _pSpUtilsStringTableTrim(PSTRING_TABLE InStringTable);
ULONG _pSpUtilsStringTableGetDataBlock(PSTRING_TABLE StringTable, PVOID* OutDataBlock);
PSTRING_TABLE WINAPI _pSpUtilsStringTableInitializeFromMemoryMappedFile(PVOID DataBlock, DWORD BlockSize, LCID Locale, DWORD ExtraDataCount);

#endif

#endif /* __SETUPAPI_PRIVATE_H */

/* EOF */
