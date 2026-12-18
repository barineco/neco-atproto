// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.negative;

import neco.atproto.stream.Stream;
import neco.atproto.wire.Wire;

public final class RemovedPathsNegative {
    public static void main(String[] args) {
        Stream.Event event = new Stream.Event("#info", null, "typeId", null);
        Object rawValue = event.value();
        Wire.Operation op = null;
        op.decodeOutput(new byte[0]);
    }
}
