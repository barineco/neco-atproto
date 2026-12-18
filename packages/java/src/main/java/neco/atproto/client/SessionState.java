// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.client;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

sealed interface RefreshState
        permits RefreshState.Unavailable, RefreshState.Available, RefreshState.Consumed {

    record Unavailable() implements RefreshState {}

    record Available(RefreshExchange.RefreshCredential credential) implements RefreshState {
        public Available {
            Objects.requireNonNull(credential, "credential");
        }

        @Override
        public String toString() {
            return "Available(<redacted>)";
        }
    }

    record Consumed() implements RefreshState {}
}

sealed interface SessionState permits SessionState.Absent, SessionState.Present {
    long revision();

    record Absent(long revision) implements SessionState {}

    record Present(long revision, RefreshState refresh, AtprotoClient.Session accessView)
            implements SessionState {
        public Present {
            Objects.requireNonNull(refresh, "refresh");
            Objects.requireNonNull(accessView, "accessView");
        }
    }
}

final class SessionHolder {
    private final AtomicReference<SessionState> state;

    SessionHolder() {
        this(new SessionState.Absent(0L));
    }

    SessionHolder(SessionState initial) {
        this.state = new AtomicReference<>(Objects.requireNonNull(initial, "initial"));
    }

    SessionState get() {
        return state.get();
    }

    Optional<AtprotoClient.Session> accessView() {
        SessionState current = state.get();
        if (current instanceof SessionState.Present present) {
            return Optional.of(present.accessView());
        }
        return Optional.empty();
    }

    boolean compareAndSet(SessionState expected, SessionState next) {
        return state.compareAndSet(
                Objects.requireNonNull(expected, "expected"),
                Objects.requireNonNull(next, "next"));
    }
}
