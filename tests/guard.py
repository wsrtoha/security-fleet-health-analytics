"""Test-only tripwire: counts and refuses sockets, subprocesses and file writes inside this process.

It is a Python-level control that shows the analyzer makes no such attempt. It is not an operating
system sandbox and does not stop native code or other processes.
"""
import builtins
import io
import os
import socket
import subprocess

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


class GuardViolation(RuntimeError):
    pass


class NoEffects:
    def __init__(self):
        self.socket_attempts = 0
        self.subprocess_attempts = 0
        self.write_attempts = 0

    def __enter__(self):
        self._saved = (socket.socket, socket.create_connection, subprocess.Popen, os.system, os.popen,
                       builtins.open, io.open, os.open)
        guard = self
        real_open, real_os_open = builtins.open, os.open

        class _Socket(socket.socket):
            def __init__(self, *a, **k):
                guard.socket_attempts += 1
                raise GuardViolation("socket refused")

        def _create(*a, **k):
            guard.socket_attempts += 1
            raise GuardViolation("socket refused")

        class _Popen:
            def __init__(self, *a, **k):
                guard.subprocess_attempts += 1
                raise GuardViolation("subprocess refused")

        def _system(*a, **k):
            guard.subprocess_attempts += 1
            raise GuardViolation("subprocess refused")

        def _open(file, mode="r", *a, **k):
            if any(c in mode for c in "wax+"):
                guard.write_attempts += 1
                raise GuardViolation("file write refused")
            return real_open(file, mode, *a, **k)

        def _os_open(path, flags, *a, **k):
            if flags & _WRITE_FLAGS:
                guard.write_attempts += 1
                raise GuardViolation("file write refused")
            return real_os_open(path, flags, *a, **k)

        socket.socket, socket.create_connection, subprocess.Popen = _Socket, _create, _Popen
        os.system, os.popen = _system, _system
        builtins.open, io.open, os.open = _open, _open, _os_open
        return self

    def __exit__(self, *exc):
        (socket.socket, socket.create_connection, subprocess.Popen, os.system, os.popen,
         builtins.open, io.open, os.open) = self._saved
        return False
