#include "patch_version.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(NcmContentMetaHeader) == 8, "NcmContentMetaHeader size");
_Static_assert(sizeof(NcmPatchMetaExtendedHeader) == 24, "NcmPatchMetaExtendedHeader size");
_Static_assert(offsetof(NcmPatchMetaExtendedHeader, required_system_version) == 8,
               "NcmPatchMetaExtendedHeader.required_system_version offset");
_Static_assert(sizeof(NcmContentInfo) == 24 && sizeof(NcmContentMetaInfo) == 16,
               "NCM content entry sizes");

typedef struct {
    u32 version;
    u32 reserved_before_id;
    u64 application_id;
    u64 reserved_after_id;
} NsLaunchVersionInput;

_Static_assert(sizeof(NsLaunchVersionInput) == 24, "NS PushLaunchVersion input size");
_Static_assert(offsetof(NsLaunchVersionInput, application_id) == 8,
               "NS PushLaunchVersion application_id offset");

static Result bad_input(void) {
    return MAKERESULT(Module_Libnx, LibnxError_BadInput);
}

static u32 read_le32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 read_le64(const u8 *p) {
    return (u64)read_le32(p) | ((u64)read_le32(p + 4) << 32);
}

static void write_le32(u8 *p, u32 v) {
    p[0] = (u8)(v & 0xFFu);
    p[1] = (u8)((v >> 8) & 0xFFu);
    p[2] = (u8)((v >> 16) & 0xFFu);
    p[3] = (u8)((v >> 24) & 0xFFu);
}

void sb_format_sysver(char *buf, size_t size, u32 sysver) {
    unsigned major = (sysver >> 26) & 0x3Fu;
    unsigned minor = (sysver >> 20) & 0x3Fu;
    unsigned micro = (sysver >> 16) & 0x0Fu;
    snprintf(buf, size, "%u.%u.%u", major, minor, micro);
}

static bool validate_patch_keys(const NcmContentMetaKey *keys, unsigned count, u64 application_id) {
    if (!keys || !application_id || !count || count > SB_PATCH_MAX_KEYS) return false;
    const u64 expected_patch_id = application_id | 0x800ULL;
    for (unsigned i = 0; i < count; i++) {
        if (keys[i].type != NcmContentMetaType_Patch || keys[i].id != expected_patch_id)
            return false;
        for (unsigned j = 0; j < i; j++) {
            if (keys[i].id == keys[j].id && keys[i].version == keys[j].version &&
                keys[i].type == keys[j].type && keys[i].install_type == keys[j].install_type)
                return false;
        }
    }
    return true;
}

static Result locate_installed_patches(u64 application_id, const NcmContentMetaKey *keys,
                                       unsigned count, NcmStorageId *storage) {
    enum { PageSize = 32, MaxEntries = 2048 };
    for (s32 index = 0; index <= MaxEntries; index += PageSize) {
        NsApplicationContentMetaStatus entries[PageSize];
        s32 written = 0;
        Result rc = nsListApplicationContentMetaStatus(application_id, index, entries, PageSize, &written);
        sb_pv_log("patch_ver: nsListApplicationContentMetaStatus(off=%d): rc=0x%08x written=%d",
                  (int)index, rc, (int)written);
        if (R_FAILED(rc)) return rc;
        if (written < 0 || written > PageSize || index + written > MaxEntries) return bad_input();
        for (s32 i = 0; i < written; i++) {
            const NsApplicationContentMetaStatus *e = &entries[i];
            if (e->meta_type != NcmContentMetaType_Patch ||
                (e->storageID != NcmStorageId_BuiltInUser && e->storageID != NcmStorageId_SdCard))
                continue;
            for (unsigned j = 0; j < count; j++) {
                if (e->application_id != keys[j].id || e->version != keys[j].version) continue;
                if (storage[j] && storage[j] != (NcmStorageId)e->storageID) {
                    sb_pv_log("patch_ver: patch %016llx v%u found in multiple writable databases (%u vs %u)",
                              (unsigned long long)keys[j].id, keys[j].version,
                              (unsigned)storage[j], (unsigned)e->storageID);
                    return bad_input();
                }
                storage[j] = (NcmStorageId)e->storageID;
            }
        }
        if (written < PageSize) {
            for (unsigned i = 0; i < count; i++) {
                if (storage[i]) continue;
                sb_pv_log("patch_ver: patch %016llx v%u not listed on writable storage",
                          (unsigned long long)keys[i].id, keys[i].version);
                return bad_input();
            }
            return 0;
        }
    }
    return bad_input();
}

static Result replace_requirement(NcmContentMetaDatabase *db, const NcmContentMetaKey *key,
                                  u64 application_id, u32 original, u32 installed) {
    enum { MaxRecordSize = 4 * 1024 * 1024 };
    const size_t minimum = sizeof(NcmContentMetaHeader) + sizeof(NcmPatchMetaExtendedHeader);
    const size_t offset = sizeof(NcmContentMetaHeader) +
                          offsetof(NcmPatchMetaExtendedHeader, required_system_version);

    u64 size = 0;
    Result rc = ncmContentMetaDatabaseGetSize(db, &size, key);
    sb_pv_log("patch_ver: ncmGetSize: rc=0x%08x size=%llu", rc, (unsigned long long)size);
    if (R_FAILED(rc)) return rc;
    if (size < minimum || size > MaxRecordSize) return bad_input();

    u8 *record = (u8 *)malloc((size_t)size);
    if (!record) return MAKERESULT(Module_Libnx, LibnxError_OutOfMemory);

    u64 read_size = 0;
    rc = ncmContentMetaDatabaseGet(db, key, &read_size, record, size);
    sb_pv_log("patch_ver: ncmGet: rc=0x%08x read=%llu", rc, (unsigned long long)read_size);
    if (R_SUCCEEDED(rc) && read_size != size) rc = bad_input();

    if (R_SUCCEEDED(rc)) {
        NcmContentMetaHeader hdr;
        memcpy(&hdr, record, sizeof(hdr));
        const size_t entries_end = sizeof(hdr) + hdr.extended_header_size +
            (size_t)hdr.content_count * sizeof(NcmContentInfo) +
            (size_t)hdr.content_meta_count * sizeof(NcmContentMetaInfo);
        if (hdr.extended_header_size < sizeof(NcmPatchMetaExtendedHeader) ||
            entries_end > size ||
            read_le64(record + sizeof(hdr)) != application_id ||
            read_le32(record + offset) != original) {
            sb_pv_log("patch_ver: metadata sanity check failed (ext=%u end=%zu size=%llu owner=%016llx req=0x%08x)",
                      hdr.extended_header_size, entries_end, (unsigned long long)size,
                      (unsigned long long)read_le64(record + sizeof(hdr)),
                      read_le32(record + offset));
            rc = bad_input();
        }
    }

    if (R_SUCCEEDED(rc)) {
        write_le32(record + offset, installed);
        rc = ncmContentMetaDatabaseSet(db, key, record, size);
        sb_pv_log("patch_ver: ncmSet(0x%08x -> 0x%08x): rc=0x%08x", original, installed, rc);
        if (R_SUCCEEDED(rc)) {
            rc = ncmContentMetaDatabaseCommit(db);
            sb_pv_log("patch_ver: ncmCommit: rc=0x%08x", rc);
            if (R_SUCCEEDED(rc)) {
                u32 readback = 0;
                rc = ncmContentMetaDatabaseGetRequiredSystemVersion(db, &readback, key);
                sb_pv_log("patch_ver: ncmVerify: rc=0x%08x readback=0x%08x expected=0x%08x",
                          rc, readback, installed);
                if (R_SUCCEEDED(rc) && readback != installed) rc = bad_input();
            }
            if (R_FAILED(rc)) {
                write_le32(record + offset, original);
                Result restore = ncmContentMetaDatabaseSet(db, key, record, size);
                sb_pv_log("patch_ver: rollback ncmSet: rc=0x%08x", restore);
                if (R_SUCCEEDED(restore)) {
                    restore = ncmContentMetaDatabaseCommit(db);
                    sb_pv_log("patch_ver: rollback ncmCommit: rc=0x%08x", restore);
                }
            }
        }
    }

    free(record);
    return rc;
}

Result sb_adjust_patch_system_version(u64 application_id,
                                      const NcmContentMetaKey *keys,
                                      unsigned count,
                                      SbPatchAdjustInfo *out_info) {
    SbPatchAdjustInfo local_info = {0};
    if (out_info) memset(out_info, 0, sizeof(*out_info));
    if (!validate_patch_keys(keys, count, application_id)) return bad_input();

    NcmStorageId storage[SB_PATCH_MAX_KEYS] = {0};
    Result rc = locate_installed_patches(application_id, keys, count, storage);
    if (R_FAILED(rc)) return rc;

    NsSystemDeliveryInfo system = {0};
    rc = nsGetSystemDeliveryInfo(&system);
    sb_pv_log("patch_ver: nsGetSystemDeliveryInfo: rc=0x%08x sysver=0x%08x",
              rc, system.data.system_update_version);
    if (R_FAILED(rc)) return rc;
    const u32 installed = system.data.system_update_version;
    if (!installed) return bad_input();
    local_info.installed_sysver = installed;

    rc = ncmInitialize();
    sb_pv_log("patch_ver: ncmInitialize: rc=0x%08x", rc);
    if (R_FAILED(rc)) {
        if (out_info) *out_info = local_info;
        return rc;
    }

    for (unsigned i = 0; i < count && R_SUCCEEDED(rc); i++) {
        NcmContentMetaDatabase db = {0};
        rc = ncmOpenContentMetaDatabase(&db, storage[i]);
        sb_pv_log("patch_ver: ncmOpenContentMetaDatabase(storage=%u): rc=0x%08x",
                  (unsigned)storage[i], rc);
        if (R_FAILED(rc)) break;

        u32 required = 0;
        rc = ncmContentMetaDatabaseGetRequiredSystemVersion(&db, &required, &keys[i]);
        char req_s[24], inst_s[24];
        sb_format_sysver(req_s, sizeof(req_s), required);
        sb_format_sysver(inst_s, sizeof(inst_s), installed);
        sb_pv_log("patch_ver: key %016llx v%u storage=%u req=0x%08x (%s) inst=0x%08x (%s) rc=0x%08x",
                  (unsigned long long)keys[i].id, keys[i].version, (unsigned)storage[i],
                  required, req_s, installed, inst_s, rc);

        if (R_SUCCEEDED(rc)) {
            local_info.checked++;
            if (required > local_info.max_original_sysver)
                local_info.max_original_sysver = required;
            if (required > installed) {
                rc = replace_requirement(&db, &keys[i], application_id, required, installed);
                if (R_SUCCEEDED(rc)) local_info.lowered++;
            }
        }
        ncmContentMetaDatabaseClose(&db);
    }

    ncmExit();
    if (out_info) *out_info = local_info;
    return rc;
}

Result sb_adjust_installed_patches(u64 application_id, SbPatchAdjustInfo *out_info) {
    if (out_info) memset(out_info, 0, sizeof(*out_info));
    if (!application_id) return bad_input();

    const u64 patch_id = application_id | 0x800ULL;
    NcmContentMetaKey keys[SB_PATCH_MAX_KEYS];
    unsigned count = 0;

    enum { PageSize = 32, MaxEntries = 2048 };
    for (s32 index = 0; index <= MaxEntries; index += PageSize) {
        NsApplicationContentMetaStatus entries[PageSize];
        s32 written = 0;
        Result rc = nsListApplicationContentMetaStatus(application_id, index, entries, PageSize, &written);
        if (R_FAILED(rc)) return rc;
        if (written < 0 || written > PageSize || index + written > MaxEntries) return bad_input();
        for (s32 i = 0; i < written; i++) {
            const NsApplicationContentMetaStatus *e = &entries[i];
            if (e->meta_type != NcmContentMetaType_Patch || e->application_id != patch_id)
                continue;
            if (e->storageID != NcmStorageId_BuiltInUser && e->storageID != NcmStorageId_SdCard)
                continue;
            bool dup = false;
            for (unsigned j = 0; j < count; j++) {
                if (keys[j].id == e->application_id && keys[j].version == e->version) {
                    dup = true;
                    break;
                }
            }
            if (!dup && count < SB_PATCH_MAX_KEYS) {
                memset(&keys[count], 0, sizeof(keys[count]));
                keys[count].id = e->application_id;
                keys[count].version = e->version;
                keys[count].type = NcmContentMetaType_Patch;
                keys[count].install_type = NcmContentInstallType_Full;
                count++;
            }
        }
        if (written < PageSize) break;
    }

    if (!count) return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    return sb_adjust_patch_system_version(application_id, keys, count, out_info);
}

static Result push_launch_version_zero(u64 application_id) {
    Result rc = avmPushLaunchVersion(application_id, 0);
    sb_pv_log("patch_ver: avmPushLaunchVersion(%016llx, 0): rc=0x%08x",
              (unsigned long long)application_id, rc);
    if (R_FAILED(rc)) return rc;

    Service manager = {0};
    rc = nsGetApplicationManagerInterface(&manager);
    sb_pv_log("patch_ver: nsGetApplicationManagerInterface: rc=0x%08x", rc);
    if (R_SUCCEEDED(rc)) {
        const NsLaunchVersionInput input = { .version = 0, .reserved_before_id = 0,
                                             .application_id = application_id, .reserved_after_id = 0 };
        rc = serviceDispatchIn(&manager, 36, input);
        sb_pv_log("patch_ver: NS cmd 36 PushLaunchVersion(%016llx, 0): rc=0x%08x",
                  (unsigned long long)application_id, rc);
        serviceClose(&manager);
    }
    return rc;
}

Result sb_reset_launch_version(u64 application_id) {
    if (!application_id) return bad_input();
    Result rc = avmInitialize();
    sb_pv_log("patch_ver: avmInitialize: rc=0x%08x", rc);
    if (R_FAILED(rc)) return rc;
    rc = push_launch_version_zero(application_id);
    avmExit();
    return rc;
}

Result sb_maybe_reset_launch_version(u64 application_id,
                                     u32 prev_update_version,
                                     u32 new_update_version,
                                     bool *was_reset,
                                     u32 *prev_launch_req) {
    if (was_reset) *was_reset = false;
    if (prev_launch_req) *prev_launch_req = 0;
    if (!application_id) return bad_input();

    Result rc = avmInitialize();
    sb_pv_log("patch_ver: avmInitialize: rc=0x%08x", rc);
    if (R_FAILED(rc)) return rc;

    u32 req = 0;
    Result grc = avmGetLaunchRequiredVersion(application_id, &req);
    sb_pv_log("patch_ver: avmGetLaunchRequiredVersion(%016llx): rc=0x%08x req=%u (prev=%u new=%u)",
              (unsigned long long)application_id, grc, req, prev_update_version, new_update_version);
    if (R_SUCCEEDED(grc) && prev_launch_req) *prev_launch_req = req;

    const bool older = prev_update_version > new_update_version;
    const bool need_reset = older || R_FAILED(grc) || req > new_update_version;
    if (need_reset) {
        rc = push_launch_version_zero(application_id);
        if (R_SUCCEEDED(rc) && was_reset) *was_reset = true;
    } else {
        rc = 0;
    }

    avmExit();
    return rc;
}
