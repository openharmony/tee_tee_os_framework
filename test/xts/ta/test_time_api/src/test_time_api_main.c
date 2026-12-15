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

#include <tee_ext_api.h>
#include <tee_log.h>
#include <securec.h>
#include <tee_time_api.h>
#include <tee_trusted_storage_api.h>
#include "test_time_api_func.h"
#include "test_caller.h"


/* SHA-256 of the CA command line followed by its uint32_t UID (Dev Kit calc_ca_caller_hash.py). */
static const uint8_t g_callerHashes[][CALLER_HASH_SIZE] = {
    { /* /vendor/bin/tee_test_time_api, UID 0 */
        0xfb, 0x7d, 0xa8, 0x24, 0xb3, 0x30, 0x5b, 0xfb,
        0x49, 0xee, 0x28, 0xf9, 0x7f, 0xb4, 0xa9, 0xf2,
        0x2e, 0x4e, 0x93, 0x7d, 0x7b, 0xfb, 0x8c, 0xa6,
        0x08, 0xb1, 0x41, 0xdb, 0xeb, 0x25, 0xd1, 0xc7,
    },
    { /* /system/bin/tee_test_time_api, UID 0 */
        0xf4, 0xe5, 0xa1, 0x81, 0x78, 0xa0, 0xb2, 0xef,
        0xa9, 0xc5, 0xfd, 0x52, 0x82, 0x8e, 0x9c, 0x1a,
        0x15, 0x92, 0xe7, 0x94, 0x42, 0x1f, 0x5b, 0x12,
        0xf1, 0xb6, 0xf6, 0xf5, 0x30, 0x2f, 0x7e, 0x77,
    },
    { /* ./tee_test_time_api, UID 0 */
        0xb7, 0xce, 0x82, 0x9a, 0x89, 0xf8, 0x5c, 0x06,
        0xe1, 0x55, 0xf3, 0x6f, 0x9a, 0x21, 0x6c, 0xbe,
        0xcb, 0xc5, 0xba, 0x06, 0x97, 0x9d, 0xd0, 0x71,
        0xfa, 0x84, 0x0e, 0xbc, 0x94, 0xd9, 0xbb, 0xea,
    },
};

TEE_Result TA_CreateEntryPoint(void)
{
    return AddTestCallers(g_callerHashes, sizeof(g_callerHashes) / sizeof(g_callerHashes[0]));
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t parmType, TEE_Param params[4], void **sessionContext)
{
    (void)parmType;
    (void)params;
    (void)sessionContext;
    tlogi("---- TA_OpenSessionEntryPoint --------");

    return TEE_SUCCESS;
}

TEE_Result TA_InvokeCommandEntryPoint(void *sessionContext, uint32_t cmdId, uint32_t parmType, TEE_Param params[4])
{
    (void)sessionContext;
    (void)parmType;
    TEE_Result ret = TestTimeApi(cmdId, params);
    if (ret != TEE_SUCCESS)
        tloge("invoke command for value failed! cmdId: %u, ret: 0x%x", cmdId, ret);

    return ret;
}

void TA_CloseSessionEntryPoint(void *sessionContext)
{
    (void)sessionContext;
    tlogi("---- TA_CloseSessionEntryPoint -----");
}

void TA_DestroyEntryPoint(void)
{
    tlogi("---- TA_DestroyEntryPoint ----");
}