"""Durable storage for the Exposure service.

State is kept as a full JSON snapshot plus an append-only event log.  Every
mutation appends one JSON line containing a transaction (a list of events),
then fsyncs the log before the HTTP response is sent.  A crash can therefore
only lose an uncommitted trailing line, which is truncated on startup.

Snapshots are replaced atomically (temp file + fsync + rename + directory
fsync), on reset and when the event log is folded.  Each snapshot has a generation number and the log file name carries
the same generation, so rotating a snapshot can never replay an old log.
"""

import json
import os


class Storage:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        try:
            os.makedirs(self.data_dir, exist_ok=True)
            writable = os.access(self.data_dir, os.W_OK)
        except OSError:
            writable = False
        if not writable:
            # Fall back to a stable per-user temporary directory when the
            # configured location is not writable (for example a host-mode
            # smoke run without a mounted /data).
            import tempfile
            self.data_dir = os.path.join(
                tempfile.gettempdir(), "exposure-data-%d" % os.getuid()
            )
            os.makedirs(self.data_dir, exist_ok=True)
        self.snapshot_path = os.path.join(self.data_dir, "state.json")
        self.gen = 0
        self.log_path = None
        self.log_fd = None

    def _fsync_dir(self):
        fd = os.open(self.data_dir, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _log_path_for(self, gen):
        return os.path.join(self.data_dir, "events.%d.log" % gen)

    def read_snapshot(self):
        if not os.path.exists(self.snapshot_path):
            return None
        with open(self.snapshot_path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def read_events(self, gen):
        path = self._log_path_for(gen)
        if not os.path.exists(path):
            return []
        with open(path, "rb") as fh:
            data = fh.read()
        if not data:
            return []
        # Truncate any incomplete trailing line left by an abrupt kill.
        if not data.endswith(b"\n"):
            cut = data.rfind(b"\n")
            good_len = cut + 1 if cut >= 0 else 0
            with open(path, "r+b") as fh:
                fh.truncate(good_len)
                fh.flush()
                os.fsync(fh.fileno())
            data = data[:good_len]
        batches = []
        for line in data.split(b"\n"):
            if not line:
                continue
            obj = json.loads(line.decode("utf-8"))
            batches.append(obj["events"])
        return batches

    def open_log(self, gen):
        self.close()
        self.gen = gen
        self.log_path = self._log_path_for(gen)
        self.log_fd = os.open(
            self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600
        )
        os.fsync(self.log_fd)
        self._fsync_dir()

    def close(self):
        if self.log_fd is not None:
            try:
                os.close(self.log_fd)
            except OSError:
                pass
            self.log_fd = None

    def append_tx(self, events):
        line = (
            json.dumps(
                {"events": events}, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8")
            + b"\n"
        )
        if self.log_fd is None:
            self.open_log(self.gen)
        view = memoryview(line)
        while view:
            written = os.write(self.log_fd, view)
            view = view[written:]
        os.fsync(self.log_fd)

    def replace_state(self, state_dict):
        """Atomically write a new snapshot and rotate to a new log generation."""
        new_gen = self.gen + 1
        tmp_path = os.path.join(self.data_dir, "state.json.tmp")
        payload = json.dumps(
            {"generation": new_gen, "state": state_dict},
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self.snapshot_path)
        self._fsync_dir()
        self.close()
        self.gen = new_gen
        # Remove logs from older generations before opening the new one, so a
        # recycled generation number can never append to a stale log.
        prefix = "events."
        for name in os.listdir(self.data_dir):
            if name.startswith(prefix) and name.endswith(".log"):
                try:
                    os.remove(os.path.join(self.data_dir, name))
                except OSError:
                    pass
        self._fsync_dir()
        self.open_log(new_gen)
