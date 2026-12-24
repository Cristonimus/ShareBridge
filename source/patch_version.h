/*
 * ShareBridge - post-install firmware & launch version lowering.
 *
 * Ported from local-update-tool (alzxk11 / Kupie 1.1.0-1.1.1):
 *  1) After NS commits a received Patch, inspect each exact Patch record in
 *     NCM's content meta database (BuiltInUser / SdCard). If its
 *     required_system_version exceeds the console's installed system version
 *     (from nsGetSystemDeliveryInfo), lower it to the installed version,
 *     commit, verify via readback, and roll back on any failure.
 *  2) Reset the recorded launch required version via AVM + NS cmd 36
 *     (PushLaunchVersion = 0) when downgrading or when AVM requires a newer
 *     version than the installed patch.
 */
#pragma once

#include <stdbool.h>
#include <switch.h>

#define SB_PATCH_MAX_KEYS 18

typedef struct {
    unsigned checked;
    unsigned lowered;
    u32 installed_sysver;
    u32 max_original_sysver;
} SbPatchAdjustInfo;

/* Provided by main.c (or the host test). */
void sb_pv_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Formats a Horizon SystemUpdateVersion (u32) as "M.m.u". */
void sb_format_sysver(char *buf, size_t size, u32 sysver);

/* Lowers required_system_version on the exact received Patch records if higher
   than the currently installed OS version. */
Result sb_adjust_patch_system_version(u64 application_id,
                                      const NcmContentMetaKey *keys,
                                      unsigned count,
                                      SbPatchAdjustInfo *out_info);

/* Scans NS for all installed writable Patch records of application_id and
   lowers any required_system_version above the current OS version. */
Result sb_adjust_installed_patches(u64 application_id, SbPatchAdjustInfo *out_info);

/* Unconditionally resets recorded launch version to 0 via AVM + NS cmd 36. */
Result sb_reset_launch_version(u64 application_id);

/* Resets recorded launch version to 0 when downgrading (prev > new), when AVM
   reports a launch requirement > new, or if AVM query fails. */
Result sb_maybe_reset_launch_version(u64 application_id,
                                     u32 prev_update_version,
                                     u32 new_update_version,
                                     bool *was_reset,
                                     u32 *prev_launch_req);
