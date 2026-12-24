#include "patch_version.h"

#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void sb_pv_log(const char *fmt, ...) {
    (void)fmt;
}

/* ---- fake Horizon services state ---- */
static const u64 APP_ID = 0x04007EF00011E000ULL;
static const u64 PATCH_ID = 0x04007EF00011E800ULL;
static const u32 INSTALLED_SYSVER = (23u << 26) | (0u << 20) | (1u << 16); /* 23.0.1 */
static const u32 HIGHER_SYSVER = (24u << 26) | (1u << 20) | (0u << 16);    /* 24.1.0 */
static const u32 LOWER_SYSVER = (22u << 26) | (0u << 20) | (0u << 16);     /* 22.0.0 */

typedef struct {
    NcmContentMetaKey key;
    NcmStorageId storage;
    u8 meta[128];
    u64 meta_size;
    u32 reported_req_sysver;
    bool present;
} FakePatch;

static FakePatch g_patches[4];
static int g_patch_count;
static u32 g_sysver;
static bool g_ncm_open;
static int g_db_open_count;
static int g_ncm_sets;
static int g_ncm_commits;
static bool g_commit_fail_first;
static bool g_readback_mismatch;
static bool g_duplicate_storage;

static bool g_avm_open;
static Result g_avm_get_rc;
static u32 g_avm_launch_req;
static int g_avm_pushes;
static u64 g_avm_last_app;
static u32 g_avm_last_ver;
static int g_ns_mgr_open;
static int g_ns_cmd36_calls;
static u64 g_ns_cmd36_app;
static u32 g_ns_cmd36_ver;

static void w32(u8 *p, u32 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static void w64(u8 *p, u64 v) { w32(p, (u32)v); w32(p + 4, (u32)(v >> 32)); }
static u32 r32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void init_patch(FakePatch *fp, u64 owner_app, u64 patch_id, u32 ver,
                       NcmStorageId st, u32 req_sysver) {
    memset(fp, 0, sizeof(*fp));
    fp->present = true;
    fp->key.id = patch_id;
    fp->key.version = ver;
    fp->key.type = NcmContentMetaType_Patch;
    fp->key.install_type = NcmContentInstallType_Full;
    fp->storage = st;
    fp->reported_req_sysver = req_sysver;

    NcmContentMetaHeader hdr = { .extended_header_size = sizeof(NcmPatchMetaExtendedHeader),
                                 .content_count = 1, .content_meta_count = 0 };
    memcpy(fp->meta, &hdr, sizeof(hdr));
    w64(fp->meta + 8, owner_app);
    w32(fp->meta + 16, req_sysver);
    fp->meta_size = sizeof(NcmContentMetaHeader) + sizeof(NcmPatchMetaExtendedHeader) + sizeof(NcmContentInfo);
}

static void reset_state(void) {
    memset(g_patches, 0, sizeof(g_patches));
    g_patch_count = 0;
    g_sysver = INSTALLED_SYSVER;
    g_ncm_open = false;
    g_db_open_count = 0;
    g_ncm_sets = 0;
    g_ncm_commits = 0;
    g_commit_fail_first = false;
    g_readback_mismatch = false;
    g_duplicate_storage = false;

    g_avm_open = false;
    g_avm_get_rc = 0;
    g_avm_launch_req = 0;
    g_avm_pushes = 0;
    g_avm_last_app = 0;
    g_avm_last_ver = 0xFFFFFFFFu;
    g_ns_mgr_open = 0;
    g_ns_cmd36_calls = 0;
    g_ns_cmd36_app = 0;
    g_ns_cmd36_ver = 0xFFFFFFFFu;
}

static FakePatch *find_patch(NcmStorageId st, const NcmContentMetaKey *key) {
    for (int i = 0; i < g_patch_count; i++) {
        if (g_patches[i].present && g_patches[i].storage == st &&
            g_patches[i].key.id == key->id && g_patches[i].key.version == key->version)
            return &g_patches[i];
    }
    return NULL;
}

/* ---- fake Horizon API implementations ---- */
Result nsListApplicationContentMetaStatus(u64 application_id, s32 index,
                                          NsApplicationContentMetaStatus *list,
                                          s32 count, s32 *total_out) {
    (void)application_id;
    NsApplicationContentMetaStatus all[16];
    int n = 0;
    /* Add a base application entry too */
    memset(&all[n], 0, sizeof(all[n]));
    all[n].meta_type = NcmContentMetaType_Application;
    all[n].storageID = NcmStorageId_GameCard;
    all[n].version = 0;
    all[n].application_id = APP_ID;
    n++;
    for (int i = 0; i < g_patch_count; i++) {
        if (!g_patches[i].present) continue;
        memset(&all[n], 0, sizeof(all[n]));
        all[n].meta_type = g_patches[i].key.type;
        all[n].storageID = (u8)g_patches[i].storage;
        all[n].version = g_patches[i].key.version;
        all[n].application_id = g_patches[i].key.id;
        n++;
        if (g_duplicate_storage && i == 0) {
            all[n] = all[n - 1];
            all[n].storageID = (all[n].storageID == NcmStorageId_SdCard)
                                   ? NcmStorageId_BuiltInUser : NcmStorageId_SdCard;
            n++;
        }
    }
    if (index >= n) { *total_out = 0; return 0; }
    int w = n - index;
    if (w > count) w = count;
    memcpy(list, all + index, (size_t)w * sizeof(*list));
    *total_out = w;
    return 0;
}

Result nsGetSystemDeliveryInfo(NsSystemDeliveryInfo *info) {
    info->data.system_update_version = g_sysver;
    return 0;
}

Result nsGetApplicationManagerInterface(Service *out) {
    out->session = 42;
    g_ns_mgr_open++;
    return 0;
}

Result ncmInitialize(void) { assert(!g_ncm_open); g_ncm_open = true; return 0; }
void ncmExit(void) { assert(g_ncm_open); g_ncm_open = false; }

Result ncmOpenContentMetaDatabase(NcmContentMetaDatabase *db, NcmStorageId storage_id) {
    assert(g_ncm_open);
    db->handle = 1;
    db->storage_id = storage_id;
    g_db_open_count++;
    return 0;
}
void ncmContentMetaDatabaseClose(NcmContentMetaDatabase *db) {
    assert(db->handle == 1);
    db->handle = 0;
    g_db_open_count--;
}

Result ncmContentMetaDatabaseGetSize(NcmContentMetaDatabase *db, u64 *out_size,
                                     const NcmContentMetaKey *key) {
    FakePatch *fp = find_patch(db->storage_id, key);
    if (!fp) return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    *out_size = fp->meta_size;
    return 0;
}

Result ncmContentMetaDatabaseGet(NcmContentMetaDatabase *db, const NcmContentMetaKey *key,
                                 u64 *out_size, void *out_data, u64 out_data_size) {
    FakePatch *fp = find_patch(db->storage_id, key);
    if (!fp || out_data_size < fp->meta_size) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memcpy(out_data, fp->meta, (size_t)fp->meta_size);
    *out_size = fp->meta_size;
    return 0;
}

Result ncmContentMetaDatabaseSet(NcmContentMetaDatabase *db, const NcmContentMetaKey *key,
                                 const void *data, u64 data_size) {
    FakePatch *fp = find_patch(db->storage_id, key);
    if (!fp || data_size > sizeof(fp->meta)) return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    memcpy(fp->meta, data, (size_t)data_size);
    fp->meta_size = data_size;
    fp->reported_req_sysver = r32(fp->meta + 16);
    g_ncm_sets++;
    return 0;
}

Result ncmContentMetaDatabaseCommit(NcmContentMetaDatabase *db) {
    (void)db;
    g_ncm_commits++;
    if (g_commit_fail_first && g_ncm_commits == 1) return MAKERESULT(5, 99);
    return 0;
}

Result ncmContentMetaDatabaseGetRequiredSystemVersion(NcmContentMetaDatabase *db,
                                                      u32 *out_version,
                                                      const NcmContentMetaKey *key) {
    FakePatch *fp = find_patch(db->storage_id, key);
    if (!fp) return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    *out_version = (g_readback_mismatch && g_ncm_sets > 0) ? 0x12345678u : fp->reported_req_sysver;
    return 0;
}

Result avmInitialize(void) { assert(!g_avm_open); g_avm_open = true; return 0; }
void avmExit(void) { assert(g_avm_open); g_avm_open = false; }

Result avmGetLaunchRequiredVersion(u64 application_id, u32 *version) {
    assert(g_avm_open);
    (void)application_id;
    if (R_FAILED(g_avm_get_rc)) return g_avm_get_rc;
    *version = g_avm_launch_req;
    return 0;
}

Result avmPushLaunchVersion(u64 application_id, u32 version) {
    assert(g_avm_open);
    g_avm_pushes++;
    g_avm_last_app = application_id;
    g_avm_last_ver = version;
    return 0;
}

void serviceClose(Service *s) {
    if (s->session == 42) { g_ns_mgr_open--; s->session = 0; }
}

Result fake_service_dispatch_in(Service *s, u32 cmd_id, const void *in, size_t in_size) {
    assert(s->session == 42 && cmd_id == 36 && in_size == 24);
    const u8 *b = (const u8 *)in;
    g_ns_cmd36_calls++;
    g_ns_cmd36_ver = r32(b);
    g_ns_cmd36_app = (u64)r32(b + 8) | ((u64)r32(b + 12) << 32);
    return 0;
}

/* ---- tests ---- */
static void test_lower_higher_sysver(void) {
    reset_state();
    init_patch(&g_patches[0], APP_ID, PATCH_ID, 65536, NcmStorageId_SdCard, HIGHER_SYSVER);
    g_patch_count = 1;
    SbPatchAdjustInfo info = {0};
    Result rc = sb_adjust_patch_system_version(APP_ID, &g_patches[0].key, 1, &info);
    assert(R_SUCCEEDED(rc));
    assert(info.checked == 1 && info.lowered == 1);
    assert(info.installed_sysver == INSTALLED_SYSVER);
    assert(info.max_original_sysver == HIGHER_SYSVER);
    assert(g_ncm_sets == 1 && g_ncm_commits == 1);
    assert(r32(g_patches[0].meta + 16) == INSTALLED_SYSVER);
    assert(!g_ncm_open && g_db_open_count == 0);
}

static void test_no_lower_when_already_compatible(void) {
    reset_state();
    init_patch(&g_patches[0], APP_ID, PATCH_ID, 65536, NcmStorageId_BuiltInUser, LOWER_SYSVER);
    g_patch_count = 1;
    SbPatchAdjustInfo info = {0};
    Result rc = sb_adjust_patch_system_version(APP_ID, &g_patches[0].key, 1, &info);
    assert(R_SUCCEEDED(rc));
    assert(info.checked == 1 && info.lowered == 0);
    assert(g_ncm_sets == 0 && g_ncm_commits == 0);
    assert(r32(g_patches[0].meta + 16) == LOWER_SYSVER);
}

static void test_rollback_on_commit_and_verify_failure(void) {
    /* Commit failure -> rollback */
    reset_state();
    init_patch(&g_patches[0], APP_ID, PATCH_ID, 131072, NcmStorageId_SdCard, HIGHER_SYSVER);
    g_patch_count = 1;
    g_commit_fail_first = true;
    SbPatchAdjustInfo info = {0};
    Result rc = sb_adjust_patch_system_version(APP_ID, &g_patches[0].key, 1, &info);
    assert(R_FAILED(rc) && info.lowered == 0);
    assert(g_ncm_sets == 2 && g_ncm_commits == 2);
    assert(r32(g_patches[0].meta + 16) == HIGHER_SYSVER);
    assert(!g_ncm_open && g_db_open_count == 0);

    /* Readback mismatch -> rollback */
    reset_state();
    init_patch(&g_patches[0], APP_ID, PATCH_ID, 131072, NcmStorageId_SdCard, HIGHER_SYSVER);
    g_patch_count = 1;
    g_readback_mismatch = true;
    rc = sb_adjust_patch_system_version(APP_ID, &g_patches[0].key, 1, &info);
    assert(R_FAILED(rc) && info.lowered == 0);
    assert(g_ncm_sets == 2 && g_ncm_commits == 2);
    assert(r32(g_patches[0].meta + 16) == HIGHER_SYSVER);
    assert(!g_ncm_open && g_db_open_count == 0);
}

static void test_safety_rejections(void) {
    /* Wrong owner app ID */
    reset_state();
    init_patch(&g_patches[0], APP_ID + 0x1000, PATCH_ID, 65536, NcmStorageId_SdCard, HIGHER_SYSVER);
    g_patch_count = 1;
    SbPatchAdjustInfo info = {0};
    assert(R_FAILED(sb_adjust_patch_system_version(APP_ID, &g_patches[0].key, 1, &info)));
    assert(g_ncm_sets == 0 && !g_ncm_open && g_db_open_count == 0);

    /* BuiltInSystem storage refused */
    reset_state();
    init_patch(&g_patches[0], APP_ID, PATCH_ID, 65536, NcmStorageId_BuiltInSystem, HIGHER_SYSVER);
    g_patch_count = 1;
    assert(R_FAILED(sb_adjust_patch_system_version(APP_ID, &g_patches[0].key, 1, &info)));
    assert(g_ncm_sets == 0);

    /* Ambiguous storage (in both BuiltInUser and SdCard) refused */
    reset_state();
    init_patch(&g_patches[0], APP_ID, PATCH_ID, 65536, NcmStorageId_SdCard, HIGHER_SYSVER);
    g_patch_count = 1;
    g_duplicate_storage = true;
    assert(R_FAILED(sb_adjust_patch_system_version(APP_ID, &g_patches[0].key, 1, &info)));
    assert(g_ncm_sets == 0);
}

static void test_adjust_installed_patches_manual(void) {
    reset_state();
    init_patch(&g_patches[0], APP_ID, PATCH_ID, 65536, NcmStorageId_SdCard, LOWER_SYSVER);
    init_patch(&g_patches[1], APP_ID, PATCH_ID, 131072, NcmStorageId_SdCard, HIGHER_SYSVER);
    g_patch_count = 2;
    SbPatchAdjustInfo info = {0};
    Result rc = sb_adjust_installed_patches(APP_ID, &info);
    assert(R_SUCCEEDED(rc));
    assert(info.checked == 2 && info.lowered == 1);
    assert(r32(g_patches[0].meta + 16) == LOWER_SYSVER);
    assert(r32(g_patches[1].meta + 16) == INSTALLED_SYSVER);
}

static void test_launch_version_reset(void) {
    bool was_reset = false;
    u32 prev_req = 0;

    /* 1. Explicit downgrade (prev > new): must reset */
    reset_state();
    g_avm_launch_req = 196608;
    Result rc = sb_maybe_reset_launch_version(APP_ID, 196608, 65536, &was_reset, &prev_req);
    assert(R_SUCCEEDED(rc) && was_reset && prev_req == 196608);
    assert(g_avm_pushes == 1 && g_avm_last_app == APP_ID && g_avm_last_ver == 0);
    assert(g_ns_cmd36_calls == 1 && g_ns_cmd36_app == APP_ID && g_ns_cmd36_ver == 0);
    assert(!g_avm_open && g_ns_mgr_open == 0);

    /* 2. Fresh install after deleting newer patch (prev==0, AVM req > new): must reset! */
    reset_state();
    g_avm_launch_req = 262144;
    rc = sb_maybe_reset_launch_version(APP_ID, 0, 131072, &was_reset, &prev_req);
    assert(R_SUCCEEDED(rc) && was_reset && prev_req == 262144);
    assert(g_avm_pushes == 1 && g_ns_cmd36_calls == 1);

    /* 3. Normal upgrade (prev < new and AVM req <= new): no reset needed */
    reset_state();
    g_avm_launch_req = 65536;
    rc = sb_maybe_reset_launch_version(APP_ID, 65536, 131072, &was_reset, &prev_req);
    assert(R_SUCCEEDED(rc) && !was_reset && prev_req == 65536);
    assert(g_avm_pushes == 0 && g_ns_cmd36_calls == 0);

    /* 4. AVM query failed: safely reset anyway */
    reset_state();
    g_avm_get_rc = MAKERESULT(9, 1);
    rc = sb_maybe_reset_launch_version(APP_ID, 0, 65536, &was_reset, &prev_req);
    assert(R_SUCCEEDED(rc) && was_reset);
    assert(g_avm_pushes == 1 && g_ns_cmd36_calls == 1);

    /* 5. Sysver formatting check */
    char s[24];
    sb_format_sysver(s, sizeof(s), INSTALLED_SYSVER);
    assert(strcmp(s, "23.0.1") == 0);
    sb_format_sysver(s, sizeof(s), HIGHER_SYSVER);
    assert(strcmp(s, "24.1.0") == 0);
}

int main(void) {
    test_lower_higher_sysver();
    test_no_lower_when_already_compatible();
    test_rollback_on_commit_and_verify_failure();
    test_safety_rejections();
    test_adjust_installed_patches_manual();
    test_launch_version_reset();
    puts("PASS: patch_version (NCM sysver lowering, rollback, safety checks, AVM+NS launch version reset)");
    return 0;
}
