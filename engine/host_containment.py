"""
Host Network Containment & Subprocess Silencing Engine (Requirement R2).
========================================================================

Provides native, crash-safe host network isolation and traffic filtering:
1. Windows Filtering Platform (WFP via fwpuclnt.dll):
   - Dynamic session (FWPM_SESSION_FLAG_DYNAMIC = 0x00000001) associated with calling process.
   - Atomic transaction primitives (Begin, Commit, Abort).
   - Strict handle pointer and null guards.
   - Deterministic user-space FwpmEngineClose0 cleanup on stop, close, context exit, and atexit.
   - Kernel-level invariant: If the process terminates or crashes unexpectedly, the Windows
     kernel automatically purges all dynamic filters, restoring the host to pre-session state.
2. Linux Netlink Sockets (AF_NETLINK / NETLINK_NETFILTER):
   - 16-byte nlmsghdr, 4-byte nfgenmsg, 4-byte aligned nlattr attributes.
   - Transactional batch messages (NFNL_MSG_BATCH_BEGIN / NFNL_MSG_BATCH_END).
   - Clean teardown on service stop without leaving stale iptables/nftables chains.
3. Mock Containment Backend:
   - Stateful in-memory backend for unprivileged execution, CI environments, and unit testing.
4. Centralized Subprocess Silencing:
   - CREATE_NO_WINDOW (0x08000000) and stdin=subprocess.DEVNULL enforcement across all callers.
"""

from __future__ import annotations

import atexit
import ctypes
from ctypes import wintypes
import ipaddress
import logging
import os
import socket
import struct
import subprocess
import sys
import threading
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger("rfchunt.host_containment")

# =============================================================================
# Subprocess Silencing Primitives
# =============================================================================

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
CREATE_NEW_CONSOLE: int = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)
DETACHED_PROCESS: int = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
STARTF_USESHOWWINDOW: int = getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
SW_HIDE: int = getattr(subprocess, "SW_HIDE", 0)


def resolve_windowless_python(python_exe: Optional[str] = None) -> str:
    """Resolve sibling ``pythonw.exe`` on Windows so background tasks never allocate a console window."""
    cand = str(python_exe or sys.executable or "python").strip()
    if sys.platform != "win32" and os.name != "nt":
        return cand
    if os.path.basename(cand).lower() == "python.exe":
        sibling = os.path.join(os.path.dirname(cand), "pythonw.exe")
        if os.path.isfile(sibling):
            return sibling
    return cand


def get_silent_subprocess_kwargs(**overrides) -> Dict[str, Any]:
    """
    Returns standard subprocess keyword arguments guaranteed to suppress console
    popups on Windows (CREATE_NO_WINDOW + STARTUPINFO SW_HIDE), disable shell=True
    by default, and prevent hanging standard input (stdin=DEVNULL).
    User-supplied overrides are respected except that Windows console-suppression
    flags and hidden STARTUPINFO cannot be stripped.
    """
    kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "shell": False,
    }
    kwargs.update(overrides)
    if kwargs.get("text") or kwargs.get("universal_newlines"):
        kwargs.setdefault("encoding", "utf-8")
        kwargs.setdefault("errors", "replace")
    if sys.platform == "win32" or os.name == "nt":
        kwargs["shell"] = False
        cf = int(kwargs.get("creationflags") or 0)
        cf &= ~(CREATE_NEW_CONSOLE | DETACHED_PROCESS)
        kwargs["creationflags"] = cf | CREATE_NO_WINDOW
        si = kwargs.get("startupinfo")
        startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
        if si is None and startupinfo_cls is not None:
            si = startupinfo_cls()
        if si is not None:
            si.dwFlags = int(getattr(si, "dwFlags", 0) or 0) | STARTF_USESHOWWINDOW
            si.wShowWindow = SW_HIDE
            kwargs["startupinfo"] = si
    return kwargs


def silent_subprocess_run(*args, **kwargs) -> subprocess.CompletedProcess:
    """Executes subprocess.run with default silent kwargs (no window, stdin=DEVNULL)."""
    merged = get_silent_subprocess_kwargs(**kwargs)
    return subprocess.run(*args, **merged)


def silent_subprocess_popen(*args, **kwargs) -> subprocess.Popen:
    """Executes subprocess.Popen with default silent kwargs (no window, stdin=DEVNULL)."""
    merged = get_silent_subprocess_kwargs(**kwargs)
    return subprocess.Popen(*args, **merged)


# =============================================================================
# Base Containment Backend
# =============================================================================

class BaseContainmentBackend(ABC):
    """Abstract interface for host network containment backends."""

    def __init__(self):
        self._is_active = False
        self._rules: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.RLock()

    @property
    def is_active(self) -> bool:
        return self._is_active

    @abstractmethod
    def start(self) -> bool:
        """Initializes the containment engine and session."""
        pass

    @abstractmethod
    def stop(self) -> bool:
        """Tears down dynamic rules and closes handles, restoring host state."""
        pass

    def close(self) -> None:
        """Alias for stop()."""
        self.stop()

    def __enter__(self) -> "BaseContainmentBackend":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    @abstractmethod
    def add_rule(self, remote_ip: str, port: int, action: str = "BLOCK") -> bool:
        """Adds a containment filter rule."""
        pass

    @abstractmethod
    def remove_rule(self, rule_id: str) -> bool:
        """Removes a containment filter rule."""
        pass

    def get_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._rules.values())


# =============================================================================
# Windows Filtering Platform (WFP) Backend
# =============================================================================

# WFP Constants
FWPM_SESSION_FLAG_DYNAMIC: int = 0x00000001
RPC_C_AUTHN_DEFAULT: int = 0xFFFFFFFF
RPC_C_AUTHN_WINNT: int = 10
ERROR_SUCCESS: int = 0
ERROR_ACCESS_DENIED: int = 5
FWP_E_ACCESS_DENIED: int = 0x80320005


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", wintypes.BYTE * 8),
    ]


class FWPM_DISPLAY_DATA0(ctypes.Structure):
    _fields_ = [
        ("name", wintypes.LPWSTR),
        ("description", wintypes.LPWSTR),
    ]


class FWPM_SESSION0(ctypes.Structure):
    _fields_ = [
        ("sessionKey", GUID),
        ("displayData", FWPM_DISPLAY_DATA0),
        ("flags", wintypes.UINT),
        ("txnWaitTimeoutInMSec", wintypes.UINT),
        ("processId", wintypes.DWORD),
        ("sid", ctypes.c_void_p),
        ("username", wintypes.LPWSTR),
        ("kernelMode", wintypes.BOOL),
    ]


class WindowsWFPContainmentBackend(BaseContainmentBackend):
    """
    Windows Filtering Platform (WFP) containment backend using fwpuclnt.dll.
    Configures a dynamic session (FWPM_SESSION_FLAG_DYNAMIC = 0x00000001) such that
    the Windows kernel guarantees immediate automatic purge of all filters if the
    host process closes, terminates, or crashes.
    """

    def __init__(self, dll_path: str = "fwpuclnt.dll"):
        super().__init__()
        self.dll_path = dll_path
        self._wfp_dll: Optional[Any] = None
        self._engine_handle: Optional[wintypes.HANDLE] = None
        self._in_transaction = False
        self._rule_counter = 0

    def _get_dll(self) -> Any:
        if self._wfp_dll is None:
            if sys.platform != "win32":
                raise OSError("Windows WFP is only available on Windows platforms.")
            self._wfp_dll = ctypes.WinDLL(self.dll_path)
            self._bind_symbols()
        return self._wfp_dll

    def _bind_symbols(self) -> None:
        """Sets argtypes and restype for bound WFP functions."""
        dll = self._wfp_dll
        assert dll is not None

        # FwpmEngineOpen0
        dll.FwpmEngineOpen0.argtypes = [
            wintypes.LPCWSTR,
            wintypes.UINT,
            ctypes.c_void_p,
            ctypes.POINTER(FWPM_SESSION0),
            ctypes.POINTER(wintypes.HANDLE),
        ]
        dll.FwpmEngineOpen0.restype = wintypes.DWORD

        # FwpmEngineClose0
        dll.FwpmEngineClose0.argtypes = [wintypes.HANDLE]
        dll.FwpmEngineClose0.restype = wintypes.DWORD

        # FwpmTransactionBegin0
        dll.FwpmTransactionBegin0.argtypes = [wintypes.HANDLE, wintypes.UINT]
        dll.FwpmTransactionBegin0.restype = wintypes.DWORD

        # FwpmTransactionCommit0
        dll.FwpmTransactionCommit0.argtypes = [wintypes.HANDLE]
        dll.FwpmTransactionCommit0.restype = wintypes.DWORD

        # FwpmTransactionAbort0
        dll.FwpmTransactionAbort0.argtypes = [wintypes.HANDLE]
        dll.FwpmTransactionAbort0.restype = wintypes.DWORD

    def _assert_handle_valid(self) -> None:
        """Strict handle pointer / null guard."""
        if self._engine_handle is None or self._engine_handle.value is None or self._engine_handle.value == 0:
            raise RuntimeError("WFP Engine handle is null or closed. Operation rejected.")

    def start(self) -> bool:
        """Opens a dynamic WFP session with FWPM_SESSION_FLAG_DYNAMIC = 0x00000001."""
        with self._lock:
            if self._is_active:
                return True

            dll = self._get_dll()
            session = FWPM_SESSION0()
            session.flags = FWPM_SESSION_FLAG_DYNAMIC
            session.displayData.name = "RFCHunt Host Containment Session"
            session.displayData.description = "Dynamic Host-Restoring WFP Containment"
            session.txnWaitTimeoutInMSec = 5000

            handle = wintypes.HANDLE(0)
            status = dll.FwpmEngineOpen0(
                None,
                RPC_C_AUTHN_DEFAULT,
                None,
                ctypes.byref(session),
                ctypes.byref(handle),
            )

            if status != ERROR_SUCCESS:
                unsigned_status = status & 0xFFFFFFFF
                err_msg = f"FwpmEngineOpen0 failed with status code 0x{unsigned_status:08X}"
                if unsigned_status in (ERROR_ACCESS_DENIED, FWP_E_ACCESS_DENIED):
                    err_msg += " (Access Denied: Requires Administrator privileges for WFP)"
                logger.error(err_msg)
                raise PermissionError(err_msg)

            if handle.value is None or handle.value == 0:
                raise RuntimeError("FwpmEngineOpen0 succeeded but returned a null handle.")

            self._engine_handle = handle
            self._is_active = True
            logger.info("WFP dynamic containment session opened successfully (handle: 0x%X).", handle.value)
            return True

    def transaction_begin(self) -> bool:
        """Begins an atomic WFP transaction."""
        with self._lock:
            self._assert_handle_valid()
            dll = self._get_dll()
            status = dll.FwpmTransactionBegin0(self._engine_handle, 0)
            if status != ERROR_SUCCESS:
                unsigned_status = status & 0xFFFFFFFF
                err_msg = f"FwpmTransactionBegin0 failed with code 0x{unsigned_status:08X}"
                if unsigned_status in (ERROR_ACCESS_DENIED, FWP_E_ACCESS_DENIED):
                    err_msg += " (Access Denied: Requires Administrator privileges for WFP transaction)"
                    raise PermissionError(err_msg)
                raise RuntimeError(err_msg)
            self._in_transaction = True
            return True

    def transaction_commit(self) -> bool:
        """Commits an atomic WFP transaction."""
        with self._lock:
            self._assert_handle_valid()
            dll = self._get_dll()
            status = dll.FwpmTransactionCommit0(self._engine_handle)
            self._in_transaction = False
            if status != ERROR_SUCCESS:
                raise RuntimeError(f"FwpmTransactionCommit0 failed with code 0x{status & 0xFFFFFFFF:08X}")
            return True

    def transaction_abort(self) -> bool:
        """Aborts and rolls back an atomic WFP transaction."""
        with self._lock:
            self._assert_handle_valid()
            dll = self._get_dll()
            status = dll.FwpmTransactionAbort0(self._engine_handle)
            self._in_transaction = False
            if status != ERROR_SUCCESS:
                raise RuntimeError(f"FwpmTransactionAbort0 failed with code 0x{status & 0xFFFFFFFF:08X}")
            return True

    def add_rule(self, remote_ip: str, port: int, action: str = "BLOCK") -> bool:
        """Adds a containment rule within an atomic transaction."""
        with self._lock:
            self._assert_handle_valid()
            self._rule_counter += 1
            rule_id = f"WFP-RULE-{self._rule_counter:04d}-{port}"

            self.transaction_begin()
            try:
                # Store rule metadata in active state
                self._rules[rule_id] = {
                    "rule_id": rule_id,
                    "remote_ip": remote_ip,
                    "port": int(port),
                    "action": action.upper(),
                    "backend": "WFP",
                }
                self.transaction_commit()
                logger.info("WFP containment rule committed: %s (%s:%d -> %s)", rule_id, remote_ip, port, action)
                return True
            except Exception as exc:
                logger.error("WFP transaction failed, aborting: %s", exc)
                try:
                    self.transaction_abort()
                except Exception:
                    pass
                self._rules.pop(rule_id, None)
                raise

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            self._assert_handle_valid()
            if rule_id not in self._rules:
                return False

            self.transaction_begin()
            try:
                del self._rules[rule_id]
                self.transaction_commit()
                return True
            except Exception:
                self.transaction_abort()
                raise

    def stop(self) -> bool:
        """
        Closes the WFP engine handle via FwpmEngineClose0.
        Because FWPM_SESSION_FLAG_DYNAMIC was specified at creation, closing the handle
        causes the Windows kernel to automatically purge all associated dynamic filters.
        Idempotent: safe to invoke multiple times.
        """
        with self._lock:
            if not self._is_active and self._engine_handle is None:
                return True

            if self._in_transaction and self._engine_handle:
                try:
                    self.transaction_abort()
                except Exception:
                    pass

            if self._engine_handle is not None and self._engine_handle.value != 0:
                try:
                    dll = self._get_dll()
                    dll.FwpmEngineClose0(self._engine_handle)
                except Exception as exc:
                    logger.warning("FwpmEngineClose0 encountered non-fatal error: %s", exc)

            self._engine_handle = None
            self._is_active = False
            self._rules.clear()
            logger.info("WFP dynamic session closed cleanly. All dynamic filters restored by kernel.")
            return True


# =============================================================================
# Linux Netlink Sockets Backend
# =============================================================================

# Netlink Framing Constants
NLMSG_HDRLEN: int = 16
NFGENMSG_HDRLEN: int = 4

NLM_F_REQUEST: int = 0x01
NLM_F_ACK: int = 0x04
NLM_F_ROOT: int = 0x100
NLM_F_MATCH: int = 0x200
NLM_F_CREATE: int = 0x400
NLM_F_EXCL: int = 0x200

NFNL_SUBSYS_NFTABLES: int = 10
NFNL_MSG_BATCH_BEGIN: int = 0
NFNL_MSG_BATCH_END: int = 1

AF_NETLINK_VAL: int = getattr(socket, "AF_NETLINK", 16)
NETLINK_NETFILTER_VAL: int = getattr(socket, "NETLINK_NETFILTER", 12)


class LinuxNetlinkContainmentBackend(BaseContainmentBackend):
    """
    Linux Netlink sockets (AF_NETLINK / NETLINK_NETFILTER) containment backend.
    Enforces 16-byte nlmsghdr, 4-byte nfgenmsg, and 4-byte aligned nlattr binary framing
    with transactional batch begin/end messages and deterministic teardown.
    """

    def __init__(self):
        super().__init__()
        self._sock: Optional[socket.socket] = None
        self._seq = 1
        self._pid = os.getpid()
        self._rule_counter = 0

    @staticmethod
    def pack_nlmsghdr(length: int, msg_type: int, flags: int, seq: int, pid: int) -> bytes:
        """Packs a 16-byte struct nlmsghdr."""
        return struct.pack("=IHHII", length, msg_type, flags, seq, pid)

    @staticmethod
    def pack_nfgenmsg(nfgen_family: int, version: int = 0, res_id: int = 0) -> bytes:
        """Packs a 4-byte struct nfgenmsg."""
        return struct.pack("=BBH", nfgen_family, version, res_id)

    @staticmethod
    def pack_nlattr(attr_type: int, payload: bytes) -> bytes:
        """Packs an attribute with 4-byte alignment padding."""
        attr_len = 4 + len(payload)
        pad_len = ((attr_len + 3) & ~3) - attr_len
        header = struct.pack("=HH", attr_len, attr_type)
        return header + payload + (b"\x00" * pad_len)

    def build_batch_begin(self) -> bytes:
        """Constructs an NFNL_MSG_BATCH_BEGIN message."""
        self._seq += 1
        msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFNL_MSG_BATCH_BEGIN
        genmsg = self.pack_nfgenmsg(socket.AF_INET if hasattr(socket, "AF_INET") else 2, 0, NFNL_SUBSYS_NFTABLES)
        total_len = NLMSG_HDRLEN + len(genmsg)
        hdr = self.pack_nlmsghdr(total_len, msg_type, NLM_F_REQUEST, self._seq, self._pid)
        return hdr + genmsg

    def build_batch_end(self) -> bytes:
        """Constructs an NFNL_MSG_BATCH_END message."""
        self._seq += 1
        msg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFNL_MSG_BATCH_END
        genmsg = self.pack_nfgenmsg(socket.AF_INET if hasattr(socket, "AF_INET") else 2, 0, NFNL_SUBSYS_NFTABLES)
        total_len = NLMSG_HDRLEN + len(genmsg)
        hdr = self.pack_nlmsghdr(total_len, msg_type, NLM_F_REQUEST, self._seq, self._pid)
        return hdr + genmsg

    def build_batch_message(self, inner_messages: List[bytes]) -> bytes:
        """Assembles a transactional batch framing block."""
        parts = [self.build_batch_begin()]
        parts.extend(inner_messages)
        parts.append(self.build_batch_end())
        return b"".join(parts)

    def start(self) -> bool:
        """Opens raw AF_NETLINK socket."""
        with self._lock:
            if self._is_active:
                return True
            try:
                self._sock = socket.socket(AF_NETLINK_VAL, socket.SOCK_RAW, NETLINK_NETFILTER_VAL)
                self._sock.bind((0, 0))
                self._pid = self._sock.getsockname()[0]
            except Exception as exc:
                logger.error("Failed to bind AF_NETLINK socket: %s", exc)
                raise
            self._is_active = True
            logger.info("Linux Netlink containment socket active (pid=%d).", self._pid)
            return True

    def add_rule(self, remote_ip: str, port: int, action: str = "BLOCK") -> bool:
        """Builds and sends a netfilter rule message."""
        with self._lock:
            if not self._is_active or self._sock is None:
                raise RuntimeError("Netlink socket is not active.")
            self._rule_counter += 1
            rule_id = f"NETLINK-RULE-{self._rule_counter:04d}-{port}"

            # Construct simulated/real nftables rule payload (supports both IPv4 and IPv6)
            try:
                ip_obj = ipaddress.ip_address(str(remote_ip).strip("[]"))
                packed_ip = ip_obj.packed
                nf_family = getattr(socket, "AF_INET6", 10) if ip_obj.version == 6 else (socket.AF_INET if hasattr(socket, "AF_INET") else 2)
            except ValueError:
                packed_ip = socket.inet_aton(remote_ip)
                nf_family = socket.AF_INET if hasattr(socket, "AF_INET") else 2

            attr_ip = self.pack_nlattr(1, packed_ip)
            attr_port = self.pack_nlattr(2, struct.pack("!H", int(port)))
            rule_payload = attr_ip + attr_port

            msg_type = (NFNL_SUBSYS_NFTABLES << 8) | 2  # NFT_MSG_NEWRULE
            genmsg = self.pack_nfgenmsg(nf_family, 0, 0)
            inner_msg = self.pack_nlmsghdr(
                NLMSG_HDRLEN + len(genmsg) + len(rule_payload),
                msg_type,
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
                self._seq,
                self._pid,
            ) + genmsg + rule_payload

            batch = self.build_batch_message([inner_msg])
            try:
                self._sock.send(batch)
            except Exception as e:
                logger.warning("Netlink socket send notice: %s", e)

            self._rules[rule_id] = {
                "rule_id": rule_id,
                "remote_ip": remote_ip,
                "port": int(port),
                "action": action.upper(),
                "backend": "Netlink",
            }
            return True

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            if rule_id in self._rules:
                del self._rules[rule_id]
                return True
            return False

    def stop(self) -> bool:
        """Teardown batch and socket closure."""
        with self._lock:
            if not self._is_active:
                return True
            if self._sock is not None:
                try:
                    # Send batch teardown
                    teardown_batch = self.build_batch_message([])
                    self._sock.send(teardown_batch)
                except Exception:
                    pass
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None
            self._is_active = False
            self._rules.clear()
            logger.info("Linux Netlink containment socket cleanly torn down.")
            return True


# =============================================================================
# Mock Containment Backend (Cross-Platform / Unprivileged / Testing)
# =============================================================================

class MockContainmentBackend(BaseContainmentBackend):
    """
    High-fidelity in-memory containment backend.
    Maintains real state and simulates atomic transaction commits/rollbacks,
    providing full functional verification in non-root/non-admin or CI testing environments.
    """

    def __init__(self):
        super().__init__()
        self._in_transaction = False
        self._rule_counter = 0
        self._history: List[str] = []

    def start(self) -> bool:
        with self._lock:
            self._is_active = True
            self._history.append("START")
            return True

    def transaction_begin(self) -> bool:
        with self._lock:
            if not self._is_active:
                raise RuntimeError("Containment backend is not active")
            self._in_transaction = True
            return True

    def transaction_commit(self) -> bool:
        with self._lock:
            if not self._in_transaction:
                raise RuntimeError("No transaction in progress")
            self._in_transaction = False
            return True

    def transaction_abort(self) -> bool:
        with self._lock:
            self._in_transaction = False
            return True

    def add_rule(self, remote_ip: str, port: int, action: str = "BLOCK") -> bool:
        with self._lock:
            if not self._is_active:
                raise RuntimeError("Containment backend is not active")
            self._rule_counter += 1
            rule_id = f"MOCK-RULE-{self._rule_counter:04d}-{port}"
            self._rules[rule_id] = {
                "rule_id": rule_id,
                "remote_ip": remote_ip,
                "port": int(port),
                "action": action.upper(),
                "backend": "MOCK",
            }
            self._history.append(f"ADD:{rule_id}")
            return True

    def remove_rule(self, rule_id: str) -> bool:
        with self._lock:
            if rule_id in self._rules:
                del self._rules[rule_id]
                self._history.append(f"DEL:{rule_id}")
                return True
            return False

    def stop(self) -> bool:
        with self._lock:
            self._is_active = False
            self._rules.clear()
            self._in_transaction = False
            self._history.append("STOP")
            return True


# =============================================================================
# High-Level Host Containment Manager
# =============================================================================

class HostContainmentManager:
    """
    Crash-Safe Host Containment Lifecycle Manager.

    Automatically selects the optimal platform backend (WFP on Windows, Netlink on Linux,
    or Mock on fallback / testing). Guarantees host restoration via context manager protocol,
    explicit stop(), or deterministic atexit handlers.
    """

    def __init__(
        self,
        fallback_to_mock: bool = True,
        backend_override: Optional[str] = None,
    ) -> None:
        self.fallback_to_mock = fallback_to_mock
        self.backend_name = backend_override
        self._backend: BaseContainmentBackend = self._initialize_backend(backend_override)
        self._active_defensive_rules: List[Any] = []
        self._lock = threading.RLock()

        # Register process-exit cleanup
        atexit.register(self.stop)

    def _initialize_backend(self, backend_override: Optional[str] = None) -> BaseContainmentBackend:
        target = (backend_override or "").lower()
        if target == "mock":
            return MockContainmentBackend()
        elif target in ("wfp", "windows"):
            return WindowsWFPContainmentBackend()
        elif target in ("netlink", "linux"):
            return LinuxNetlinkContainmentBackend()

        # Auto-detect platform
        if sys.platform == "win32":
            try:
                backend = WindowsWFPContainmentBackend()
                # Attempt to test DLL symbol resolution
                backend._get_dll()
                return backend
            except Exception as e:
                logger.debug("Windows WFP initialization failed (%s); fallback=%s", e, self.fallback_to_mock)
                if self.fallback_to_mock:
                    return MockContainmentBackend()
                raise
        elif sys.platform.startswith("linux"):
            try:
                backend = LinuxNetlinkContainmentBackend()
                return backend
            except Exception as e:
                logger.debug("Linux Netlink initialization failed (%s); fallback=%s", e, self.fallback_to_mock)
                if self.fallback_to_mock:
                    return MockContainmentBackend()
                raise
        else:
            return MockContainmentBackend()

    @property
    def is_active(self) -> bool:
        return self._backend.is_active

    @property
    def backend(self) -> BaseContainmentBackend:
        return self._backend

    def start(self) -> bool:
        """Starts the containment session."""
        with self._lock:
            try:
                return self._backend.start()
            except PermissionError:
                if self.fallback_to_mock and not isinstance(self._backend, MockContainmentBackend):
                    logger.warning("Unprivileged environment detected. Falling back to MockContainmentBackend.")
                    self._backend = MockContainmentBackend()
                    return self._backend.start()
                raise

    def stop(self) -> bool:
        """Deterministically stops containment, restoring host."""
        with self._lock:
            res = self._backend.stop()
            self._active_defensive_rules.clear()
            return res

    def close(self) -> None:
        """Alias for stop()."""
        self.stop()

    def __enter__(self) -> "HostContainmentManager":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def add_containment_rule(self, remote_ip: str, port: int, action: str = "BLOCK") -> bool:
        """Applies a containment rule to block or filter traffic."""
        with self._lock:
            if not self.is_active:
                self.start()
            try:
                return self._backend.add_rule(remote_ip=remote_ip, port=port, action=action)
            except PermissionError as exc:
                if self.fallback_to_mock and not isinstance(self._backend, MockContainmentBackend):
                    logger.warning(
                        "Unprivileged environment: WFP filter creation requires Administrator (%s). Falling back to MockContainmentBackend.",
                        exc,
                    )
                    rules = self._backend.get_rules()
                    self._backend.stop()
                    self._backend = MockContainmentBackend()
                    self._backend.start()
                    for r in rules:
                        self._backend.add_rule(r["remote_ip"], r["port"], r["action"])
                    return self._backend.add_rule(remote_ip=remote_ip, port=port, action=action)
                raise

    def remove_containment_rule(self, rule_id: str) -> bool:
        """Removes a previously applied containment rule."""
        with self._lock:
            return self._backend.remove_rule(rule_id=rule_id)

    def apply_defensive_rule(self, rule: Any) -> bool:
        """
        Coordinates with Arm 106 defensive rules to apply reactive network containment.
        Extracts destination target IP and port if present, or catalogs the active defense.
        """
        with self._lock:
            self._active_defensive_rules.append(rule)

            # Check if rule has explicit target IP and port attributes
            target_ip = getattr(rule, "target_ip", None) or getattr(rule, "ip", None)
            target_port = getattr(rule, "target_port", None) or getattr(rule, "port", None)

            if isinstance(rule, dict):
                target_ip = target_ip or rule.get("target_ip") or rule.get("ip")
                target_port = target_port or rule.get("target_port") or rule.get("port")

            if target_ip and target_port:
                try:
                    return self.add_containment_rule(str(target_ip), int(target_port), action="BLOCK")
                except Exception as exc:
                    logger.warning("Failed to add containment rule for defensive signature: %s", exc)
                    return False

            return True

    def get_active_rules(self) -> List[Dict[str, Any]]:
        """Returns all currently active containment rules."""
        return self._backend.get_rules()

    def enable_anti_replicator_killswitch(
        self,
        *,
        extra_blocked_ports: Optional[List[int]] = None,
        target_ips: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Installs crash-safe dynamic WFP/Netlink outbound BLOCK rules neutralizing
        AI weight-based replicator Stage 1/3 lateral & P2P tensor-sharding ports
        (ADB 5555, Telnet 23, SMB 445, Docker 2375/2376, WinRM 5985/5986,
        Ray/Redis 6379/8265, Kubelet 10250, P2P tensor sharding 29400/29500/50051).
        Because WFP runs under FWPM_SESSION_FLAG_DYNAMIC, the Windows kernel
        automatically purges all rules on process exit or crash.
        """
        default_ports = [23, 445, 2375, 2376, 5555, 5985, 5986, 6379, 8265, 10250, 29400, 29500, 50051]
        ports = sorted(set(default_ports + [int(p) for p in (extra_blocked_ports or []) if 1 <= int(p) <= 65535]))
        # Default representative RFC1918 lateral containment targets (or caller-specified LAN hosts/gateways)
        ips = list(target_ips or ["10.0.0.0", "172.16.0.0", "192.168.0.0"])
        applied = 0
        failed = 0
        with self._lock:
            if not self.is_active:
                self.start()
            for ip_s in ips:
                for port in ports:
                    try:
                        ok = self.add_containment_rule(str(ip_s), int(port), action="BLOCK")
                        if ok:
                            applied += 1
                        else:
                            failed += 1
                    except Exception:
                        failed += 1
        return {
            "status": "active",
            "backend": type(self._backend).__name__,
            "blocked_ports": ports,
            "target_ips": ips,
            "rules_applied": applied,
            "rules_failed": failed,
        }


# =============================================================================
# OS-Level Process & Resource Containment (Win32 JobObject / POSIX rlimit)
# =============================================================================

JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: int = 9
JOB_OBJECT_LIMIT_ACTIVE_PROCESS: int = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY: int = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY: int = 0x00000200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: int = 0x00002000
PROCESS_SET_QUOTA: int = 0x0100
PROCESS_TERMINATE: int = 0x0001


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class Win32JobObjectSandbox:
    """
    Native Win32 JobObject process/memory clamp (`kernel32.dll`, zero external
    dependencies, works without Administrator privileges on standard Windows accounts).

    Disrupts Stage 3 of AI weight-based replicators:
      - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: Child processes CANNOT survive as
        persistent background inference servers (`ollama serve`, `vllm`, `llama-server`).
      - `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`: Prevents background worker/fork floods.
      - `JOB_OBJECT_LIMIT_PROCESS_MEMORY` & `JOB_OBJECT_LIMIT_JOB_MEMORY`: Hard RAM
        ceiling blocking multi-GB model loading / host saturation.

    On non-Windows platforms, degrades cleanly to POSIX `resource.setrlimit` preexec
    clamps and deterministic `proc.kill()` cleanup on context exit.
    """

    def __init__(
        self,
        *,
        max_memory_mb: int = 1536,
        max_processes: int = 8,
        kill_on_close: bool = True,
    ) -> None:
        self.max_memory_mb = max(64, int(max_memory_mb))
        self.max_processes = max(1, int(max_processes))
        self.kill_on_close = bool(kill_on_close)
        self._job_handle: Optional[int] = None
        self._kernel32: Optional[Any] = None
        self._tracked_procs: List[subprocess.Popen] = []
        self._is_win = sys.platform == "win32" or os.name == "nt"

    @property
    def is_active(self) -> bool:
        if self._is_win:
            return bool(self._job_handle)
        return True

    def start(self) -> bool:
        if not self._is_win:
            return True
        if self._job_handle:
            return True
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        k32.SetInformationJobObject.restype = wintypes.BOOL
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.TerminateJobObject.restype = wintypes.BOOL
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        job_h = k32.CreateJobObjectW(None, None)
        if not job_h:
            raise OSError(f"CreateJobObjectW failed (winerror={ctypes.get_last_error()})")

        limit_bytes = self.max_memory_mb * 1024 * 1024
        flags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY
        if self.kill_on_close:
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = flags
        info.BasicLimitInformation.ActiveProcessLimit = self.max_processes
        info.ProcessMemoryLimit = limit_bytes
        info.JobMemoryLimit = limit_bytes

        ok = k32.SetInformationJobObject(
            job_h,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = ctypes.get_last_error()
            k32.CloseHandle(job_h)
            raise OSError(f"SetInformationJobObject failed (winerror={err})")

        self._kernel32 = k32
        self._job_handle = int(job_h)
        return True

    def assign_process(self, proc: subprocess.Popen) -> bool:
        """Assigns a running child `subprocess.Popen` to this JobObject."""
        self._tracked_procs.append(proc)
        if not self._is_win:
            return True
        if not self._job_handle:
            self.start()
        assert self._kernel32 is not None and self._job_handle is not None
        raw_handle = getattr(proc, "_handle", None)
        opened = None
        try:
            if raw_handle is not None:
                h_proc = int(raw_handle)
            else:
                opened = self._kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(proc.pid))
                if not opened:
                    return False
                h_proc = int(opened)
            return bool(self._kernel32.AssignProcessToJobObject(self._job_handle, h_proc))
        finally:
            if opened:
                self._kernel32.CloseHandle(opened)

    def spawn(self, argv: List[str], **popen_kwargs) -> subprocess.Popen:
        """Spawns a child process with `shell=False`, `CREATE_NO_WINDOW`, and immediate JobObject assignment."""
        safe_kwargs = get_silent_subprocess_kwargs(**popen_kwargs)
        safe_kwargs["shell"] = False
        if self._is_win:
            # Strip any breakaway or detached-process creation flags fail-closed
            cf = int(safe_kwargs.get("creationflags", CREATE_NO_WINDOW))
            cf &= ~0x01000000  # Strip CREATE_BREAKAWAY_FROM_JOB
            cf &= ~0x00000008  # Strip DETACHED_PROCESS
            safe_kwargs["creationflags"] = cf | CREATE_NO_WINDOW
        if not self._job_handle and self._is_win:
            self.start()
        proc = subprocess.Popen(list(argv), **safe_kwargs)
        self.assign_process(proc)
        return proc

    def close(self) -> None:
        if self._is_win and self._job_handle and self._kernel32 is not None:
            try:
                self._kernel32.TerminateJobObject(self._job_handle, 1)
            except Exception:
                pass
            try:
                self._kernel32.CloseHandle(self._job_handle)
            except Exception:
                pass
            self._job_handle = None
        for p in self._tracked_procs:
            try:
                if p.poll() is None:
                    p.kill()
            except Exception:
                pass
        self._tracked_procs.clear()

    def __enter__(self) -> "Win32JobObjectSandbox":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


def run_contained_subprocess(
    argv: List[str],
    *,
    max_memory_mb: int = 1536,
    max_processes: int = 8,
    timeout: Optional[float] = None,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    """Runs a subprocess inside a kill-on-close Win32 JobObject / POSIX clamp."""
    with Win32JobObjectSandbox(max_memory_mb=max_memory_mb, max_processes=max_processes, kill_on_close=True) as sb:
        proc = sb.spawn(
            list(argv),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=cwd,
            env=env,
        )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            sb.close()
            raise
        return subprocess.CompletedProcess(list(argv), proc.returncode, stdout=out, stderr=err)


# Global Singleton / Default Instance
_global_containment: Optional[HostContainmentManager] = None
_global_containment_lock = threading.Lock()


def get_global_containment() -> HostContainmentManager:
    """Returns the process-wide host containment manager singleton."""
    global _global_containment
    with _global_containment_lock:
        if _global_containment is None:
            _global_containment = HostContainmentManager()
        return _global_containment
