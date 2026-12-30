// SPDX-FileCopyrightText: 2026 XBAB Tech, LLC
// SPDX-License-Identifier: MIT
#pragma once
#include <windows.h>
#include <stddef.h>
#include <stdint.h>

int etw_start(HANDLE mouse);
void etw_stop(void);
int etw_pair_simple(const int64_t *user_t, size_t n, int64_t *out_t, int64_t qpf,
                    size_t *out_matched, size_t *out_irq, size_t *out_cmp);
