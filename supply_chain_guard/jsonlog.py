"""JSON Lines log: one object per line, appended as soon as something happens.

Record types (every record has v, time, pid):
  start    mode, python
  finding  import, culprit, kind (see policy.py), target, action (block | refuse | hide | ignore | record),
           after_import (true: by a thread the package left running)
  import   import, result (clean | recorded | blocked), findings, error
Values of variables and contents of files are never logged; targets (paths,
commands, host names) are."""
import os
import sys
from datetime import datetime, timezone
from json import dumps as _dumps
from os import close as _close, open as _open, write as _write  # a package may replace them in os

SCHEMA_VERSION = 1


class JsonLog:
    __slots__ = ("path", "_on_error", "_failed")

    def __init__(self, path, on_error):
        init = super().__setattr__
        # Absolute from the start: the process may change directory later.
        init("path", os.path.realpath(os.path.expanduser(path)))
        init("_on_error", on_error)
        init("_failed", [])  # not empty once a write has failed

    def __setattr__(self, name, value):
        raise AttributeError("the JSON log cannot be changed")

    def __delattr__(self, name):
        raise AttributeError("the JSON log cannot be changed")

    def is_own_open(self, path):
        """For the audit hook, on an `open` event: is it write() below opening the log?
        Told from the stack: a flag could be set by a package."""
        return path is self.path and sys._getframe(2).f_code is _WRITE_CODE

    def write(self, record_type, **fields):
        record = {"v": SCHEMA_VERSION, "type": record_type,
                  "time": datetime.now(timezone.utc).isoformat(), "pid": os.getpid(), **fields}
        try:
            # ASCII output: a file name with undecodable bytes must not break the log.
            data = (_dumps(record) + "\n").encode("ascii")
            # Opened for every record, not kept open: programs that close all
            # descriptors (daemons) would make us write into someone else's file.
            fd = _open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                _write(fd, data)
            finally:
                _close(fd)
        except OSError as e:
            if not self._failed:
                self._failed.append(True)
                self._on_error(f"cannot write the JSON log {self.path}: {e}; findings are NOT logged there")


_WRITE_CODE = JsonLog.write.__code__
