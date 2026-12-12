// Copyright 2024-2026 The DNS-AID Authors
// SPDX-License-Identifier: Apache-2.0

import { defineConfig } from "vitest/config";
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: process.env.DNS_AID_LIVE ? [] : ["test/live.test.ts"],
  },
});
