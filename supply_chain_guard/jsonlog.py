"""JSON Lines log: one object per line, appended as soon as something happens.

Record types (every record has v, time, pid):
  start    mode, python
  finding  import, culprit, kind (see policy.py), target, action (block | hide | ignore | record),
           after_import (true: by a thread the package left running)
  import   import, result (clean | recorded | blocked), findings, error
Values of variables and contents of files are never logged; targets (paths,
commands, host names) are."""
import json
import os
import threading
from datetime import datetime, timezone

SCHEMA_VERSION = 1


class JsonLog:
    def __init__(self, path, on_error):
        # Absolute from the start: the process may change directory later.
        self.path = os.path.realpath(os.path.expanduser(path))
        self._on_error = on_error
        self._failed = False
        self._local = threading.local()

    @property
    def busy(self):
        """True while this thread is writing the log: the audit hook must let the
        guard's own open() through."""
        return getattr(self._local, "busy", False)

    def write(self, record_type, **fields):
        record = {"v": SCHEMA_VERSION, "type": record_type,
                  "time": datetime.now(timezone.utc).isoformat(), "pid": os.getpid(), **fields}
        self._local.busy = True
        try:
            # ASCII output: a file name with undecodable bytes must not break the log.
            data = (json.dumps(record) + "\n").encode("ascii")
            # Opened for every record, not kept open: programs that close all
            # descriptors (daemons) would make us write into someone else's file.
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
        except OSError as e:
            if not self._failed:
                self._failed = True
                self._on_error(f"cannot write the JSON log {self.path}: {e}; findings are NOT logged there")
        finally:
            self._local.busy = False
