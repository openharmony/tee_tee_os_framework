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
    { /* /vendor/bin/tee_test_trusted_storage_api, UID 0 */
        0x00, 0x23, 0x3b, 0x82, 0x0c, 0x09, 0x72, 0x87,
        0xa2, 0xb3, 0x86, 0xd6, 0x84, 0x6c, 0x2c, 0xd0,
        0x9b, 0xcc, 0x3a, 0x77, 0xca, 0xf1, 0x2c, 0x94,
        0x91, 0xa6, 0xa6, 0xe5, 0xbc, 0xc2, 0xc8, 0x5f,
    },
    { /* /system/bin/tee_test_trusted_storage_api, UID 0 */
        0x34, 0x99, 0xb3, 0x19, 0xaf, 0xac, 0x6c, 0xd8,
        0xb9, 0x6d, 0x16, 0xec, 0x7e, 0x07, 0x4b, 0x30,
        0xbd, 0x05, 0x2b, 0x38, 0x80, 0x49, 0xa1, 0xf6,
        0xeb, 0xbf, 0xa2, 0x2f, 0x20, 0x5b, 0xde, 0x7c,
    },
    { /* ./tee_test_trusted_storage_api, UID 0 */
        0x8a, 0x2c, 0x7f, 0x21, 0x7e, 0x59, 0x2a, 0xb5,
        0x87, 0x9e, 0x47, 0x7b, 0x3b, 0x0c, 0x7b, 0x20,
        0xf1, 0xf9, 0x72, 0x0d, 0x77, 0xaa, 0xbb, 0xf7,
        0x59, 0xa2, 0xf7, 0xa6, 0x71, 0x92, 0x72, 0x1d,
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

#include <string.h>
char object_id1[] = "sec_storage_data/testfile";  //save in temporary partition
char rename_object_id1[] = "sec_storage_data/testfile_re";  //save in temporary partition

char object_init_data1[] = "Randomly assign a string of ints";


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
                return TEE_ERROR_GENERIC;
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