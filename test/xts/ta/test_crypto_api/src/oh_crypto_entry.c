/*
 * Copyright (C) 2022 Huawei Technologies Co., Ltd.
 * Licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 * http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#include "tee_ext_api.h"
#include "cases_entry.h"
#include "test_caller.h"


// TA_INVOKE_CMD
enum {
    CMD_RUN_BY_FUN_SEQ = 0,
};

/* SHA-256 of the CA command line followed by its uint32_t UID (Dev Kit calc_ca_caller_hash.py). */
static const uint8_t g_callerHashes[][CALLER_HASH_SIZE] = {
    { /* /vendor/bin/tee_test_crypto_api, UID 0 */
        0x76, 0x92, 0xf5, 0xc4, 0xbe, 0xcc, 0x7b, 0x22,
        0xff, 0xfa, 0x19, 0xdb, 0x40, 0x08, 0x28, 0xce,
        0xee, 0xea, 0xde, 0xad, 0x21, 0x42, 0x89, 0x24,
        0x90, 0x27, 0x5b, 0x7e, 0x3d, 0x42, 0x36, 0x4c,
    },
    { /* /system/bin/tee_test_crypto_api, UID 0 */
        0xbe, 0xbc, 0x4d, 0x9c, 0xdf, 0x30, 0xe3, 0x4d,
        0x78, 0x39, 0x30, 0x40, 0x50, 0x9e, 0xd4, 0xc1,
        0xa6, 0x0a, 0x08, 0x07, 0x59, 0xc2, 0xf7, 0x1f,
        0xeb, 0xea, 0xcc, 0x69, 0xf0, 0xdb, 0x2e, 0x01,
    },
    { /* ./tee_test_crypto_api, UID 0 */
        0x8b, 0xa4, 0x6d, 0x9b, 0x04, 0x84, 0xdf, 0x26,
        0xa0, 0x43, 0xfa, 0xee, 0x14, 0xa6, 0xee, 0x38,
        0x63, 0x1e, 0xe6, 0x4d, 0xba, 0x8d, 0x43, 0x55,
        0x13, 0xca, 0xb3, 0xc3, 0xc4, 0x82, 0x4d, 0xd1,
    },
};

TEE_Result TA_CreateEntryPoint(void)
{
    return AddTestCallers(g_callerHashes, sizeof(g_callerHashes) / sizeof(g_callerHashes[0]));
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t paramTypes, TEE_Param params[4], void **sessionContext)
{
    (void)paramTypes;
    (void)params;
    (void)sessionContext;
    tlogi("in %s\n", __func__);
    return TEE_SUCCESS;
}

TEE_Result TA_InvokeCommandEntryPoint(void *session_context, uint32_t cmd_id, uint32_t paramTypes, TEE_Param params[4])
{
    (void)session_context;
    // check params
    if (!check_param_type(paramTypes,
        TEE_PARAM_TYPE_MEMREF_INOUT,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE)) {
        tloge("%s:error, invalid param_types\n", __func__);
        return TEE_ERROR_BAD_PARAMETERS;
    }
    tlogi("%s:cmd_id is %d\n", __func__, cmd_id);
    int ret;
    switch (cmd_id) {
        case CMD_RUN_BY_FUN_SEQ: {
            ret = RunCaseEntryByName((const char *)params[0].memref.buffer, 1, 0);
            if (ret != 0) {
                tloge("[%s]:RunCaseEntryByName fail\n", __func__);
                return -1;
            }
            tlogi("[%s]:RunCaseEntryByName success\n", __func__);
            return 0;
        }
        default:
            return 0;
    }
}

void TA_CloseSessionEntryPoint(void *session_context)
{
    (void)session_context;
    tlogi("in %s.\n", __func__);
}

void TA_DestroyEntryPoint(void)
{
    tlogi("in %s.\n", __func__);
}
