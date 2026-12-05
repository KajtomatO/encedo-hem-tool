/*
 * status_cmd.h — hem-tool `status`: the device report (see status_cmd.c).
 *
 * implements: REQ-TOOL-001
 */
#ifndef HEM_TOOL_STATUS_CMD_H
#define HEM_TOOL_STATUS_CMD_H

#include <stdio.h>

#include "ehem/ehem.h"

/*
 * `status` over `ctx` (created WITHOUT the firmware check at connect):
 * GET /api/system/status, then ONE GET /api/system/version that is also the
 * firmware check (judged here by the SDK's rule, REQ-TOOL-031). Prints the report on `out` (Device `url`, then the status and
 * version lines); the firmware-state lines that 1.3.x reports only when
 * they apply (format, fls_state, logger, defrag, keystore) are printed only
 * when present. Status keeps working on any firmware: it reports first, and
 * only then a firmware this hem-tool does not support ends the run with
 * HEM_TOOL_EXIT_FIRMWARE (15) and the refusal on `err`. Returns 0, 1 (a
 * failed read, detail on `err`), HEM_TOOL_EXIT_STATE (16: a 503 soft brick,
 * REQ-TOOL-032) or HEM_TOOL_EXIT_FIRMWARE.
 * NULL streams mean stdout / stderr.
 */
int hem_status_run(ehem_ctx *ctx, const char *url, FILE *out, FILE *err);

#endif /* HEM_TOOL_STATUS_CMD_H */
