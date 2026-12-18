# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import TypeAlias

from .refresh_exchange import RefreshCredential


@dataclass(frozen=True, slots=True)
class AccessSession:
    did: str
    handle: str
    access_jwt: str

    def __repr__(self) -> str:
        return (
            f"AccessSession(did={self.did!r}, handle={self.handle!r}, "
            "access_jwt='<redacted>')"
        )


@dataclass(frozen=True, slots=True)
class UnavailableRefresh:
    pass


@dataclass(frozen=True, slots=True)
class AvailableRefresh:
    credential: RefreshCredential

    def __repr__(self) -> str:
        return "AvailableRefresh(credential='<redacted>')"


@dataclass(frozen=True, slots=True)
class ConsumedRefresh:
    pass


RefreshState: TypeAlias = UnavailableRefresh | AvailableRefresh | ConsumedRefresh


@dataclass(frozen=True, slots=True)
class AbsentState:
    revision: int


@dataclass(frozen=True, slots=True)
class PresentState:
    revision: int
    refresh: RefreshState
    access: AccessSession


HolderState: TypeAlias = AbsentState | PresentState


@dataclass(frozen=True, slots=True)
class CasSuccess:
    revision: int


@dataclass(frozen=True, slots=True)
class CasSuperseded:
    current_revision: int


CompareAndSetResult: TypeAlias = CasSuccess | CasSuperseded


class SessionHolder:
    __slots__ = ("_lock", "_revision", "_refresh", "_access")

    def __init__(
        self,
        access: AccessSession | None = None,
        refresh: RefreshState | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._revision = 0
        if access is None:
            self._access: AccessSession | None = None
            self._refresh: RefreshState = UnavailableRefresh()
        else:
            self._access = AccessSession(
                did=access.did,
                handle=access.handle,
                access_jwt=access.access_jwt,
            )
            self._refresh = refresh if refresh is not None else UnavailableRefresh()

    def snapshot(self) -> HolderState:
        with self._lock:
            if self._access is None:
                return AbsentState(revision=self._revision)
            return PresentState(
                revision=self._revision,
                refresh=self._refresh,
                access=self._access,
            )

    def compare_and_set(
        self,
        expected_revision: int,
        next_access: AccessSession | None,
        next_refresh: RefreshState,
    ) -> CompareAndSetResult:
        with self._lock:
            if self._revision != expected_revision:
                return CasSuperseded(current_revision=self._revision)
            next_revision = expected_revision + 1
            self._revision = next_revision
            if next_access is None:
                self._access = None
                self._refresh = UnavailableRefresh()
            else:
                self._access = AccessSession(
                    did=next_access.did,
                    handle=next_access.handle,
                    access_jwt=next_access.access_jwt,
                )
                self._refresh = next_refresh
            return CasSuccess(revision=next_revision)

    def __repr__(self) -> str:
        with self._lock:
            return (
                f"SessionHolder(revision={self._revision}, "
                f"present={self._access is not None}, "
                f"refresh={type(self._refresh).__name__})"
            )
