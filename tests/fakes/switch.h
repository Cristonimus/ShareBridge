#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef int64_t s64;
typedef u32 Result;

#define R_SUCCEEDED(res) ((res) == 0)
#define R_FAILED(res) ((res) != 0)
#define MAKERESULT(mod, desc) ((((mod) & 0x1FFu) | (((desc) & 0x1FFFu) << 9)))
#define Module_Libnx 345u
#define LibnxError_BadInput 1u
#define LibnxError_NotFound 2u
#define LibnxError_OutOfMemory 3u

typedef enum {
    NcmStorageId_None = 0,
    NcmStorageId_GameCard = 2,
    NcmStorageId_BuiltInSystem = 3,
    NcmStorageId_BuiltInUser = 4,
    NcmStorageId_SdCard = 5,
} NcmStorageId;

typedef enum {
    NcmContentMetaType_Application = 0x80,
    NcmContentMetaType_Patch = 0x81,
} NcmContentMetaType;

typedef enum {
    NcmContentInstallType_Full = 0,
} NcmContentInstallType;

typedef struct {
    u64 id;
    u32 version;
    u8 type;
    u8 install_type;
    u8 padding[2];
} NcmContentMetaKey;

typedef struct {
    u8 meta_type;
    u8 storageID;
    u8 storageID_extra;
    u8 padding;
    u32 version;
    u64 application_id;
} NsApplicationContentMetaStatus;

typedef struct {
    struct {
        u32 system_update_version;
    } data;
} NsSystemDeliveryInfo;

typedef struct {
    u16 extended_header_size;
    u16 content_count;
    u16 content_meta_count;
    u8 attributes;
    u8 storage_id;
} NcmContentMetaHeader;

typedef struct {
    u64 application_id;
    u32 required_system_version;
    u32 extended_data_size;
    u8 reserved[8];
} NcmPatchMetaExtendedHeader;

typedef struct { u8 raw[24]; } NcmContentInfo;
typedef struct { u8 raw[16]; } NcmContentMetaInfo;

typedef struct {
    u32 handle;
    NcmStorageId storage_id;
} NcmContentMetaDatabase;

typedef struct {
    u32 session;
} Service;

Result nsListApplicationContentMetaStatus(u64 application_id, s32 index,
                                          NsApplicationContentMetaStatus *list,
                                          s32 count, s32 *total_out);
Result nsGetSystemDeliveryInfo(NsSystemDeliveryInfo *info);
Result nsGetApplicationManagerInterface(Service *out);

Result ncmInitialize(void);
void ncmExit(void);
Result ncmOpenContentMetaDatabase(NcmContentMetaDatabase *db, NcmStorageId storage_id);
void ncmContentMetaDatabaseClose(NcmContentMetaDatabase *db);
Result ncmContentMetaDatabaseGetSize(NcmContentMetaDatabase *db, u64 *out_size,
                                     const NcmContentMetaKey *key);
Result ncmContentMetaDatabaseGet(NcmContentMetaDatabase *db, const NcmContentMetaKey *key,
                                 u64 *out_size, void *out_data, u64 out_data_size);
Result ncmContentMetaDatabaseSet(NcmContentMetaDatabase *db, const NcmContentMetaKey *key,
                                 const void *data, u64 data_size);
Result ncmContentMetaDatabaseCommit(NcmContentMetaDatabase *db);
Result ncmContentMetaDatabaseGetRequiredSystemVersion(NcmContentMetaDatabase *db,
                                                      u32 *out_version,
                                                      const NcmContentMetaKey *key);

Result avmInitialize(void);
void avmExit(void);
Result avmGetLaunchRequiredVersion(u64 application_id, u32 *version);
Result avmPushLaunchVersion(u64 application_id, u32 version);

void serviceClose(Service *s);
Result fake_service_dispatch_in(Service *s, u32 cmd_id, const void *in, size_t in_size);
#define serviceDispatchIn(s, cmd, in) fake_service_dispatch_in((s), (cmd), &(in), sizeof(in))
