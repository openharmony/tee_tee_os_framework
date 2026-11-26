/*
 * Copyright (C) 2022 Huawei Technologies Co., Ltd.
 * Licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#ifndef XTS_TEST_CALLER_H
#define XTS_TEST_CALLER_H

#include <tee_ext_api.h>
#include <tee_log.h>

#define CALLER_HASH_SIZE 32

static inline TEE_Result AddTestCallers(const uint8_t hashes[][CALLER_HASH_SIZE], size_t count)
{
    for (size_t i = 0; i < count; i++) {
        TEE_Result ret = AddCaller_CA(hashes[i], CALLER_HASH_SIZE);
        if (ret != TEE_SUCCESS) {
            tloge("AddCaller_CA failed, ret: 0x%x", ret);
            return ret;
        }
    }
    return TEE_SUCCESS;
}

#endif
