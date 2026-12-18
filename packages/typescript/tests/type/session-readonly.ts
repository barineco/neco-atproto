// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import { AtprotoClient } from "../../src/lib.js";

const client = new AtprotoClient("https://pds.example");
// @ts-expect-error
client.session = null;
