#!/usr/bin/env python3
"""Controllable SFTP test server (AsyncSSH) for CloudSync Wave 29 SSH acceptance.

Supports:
- Selectable SFTP extension sets (`all`, `no_copy_no_statvfs`, `no_posix_rename`, `bad_statvfs`)
- Dual-namespace lexical/canonical root simulation (`standard`, `synology_volume1`, `windows_drive_mapped`)
- Out-of-bounds symlink (`S_IFLNK`) and stealth directory-alias (`S_IFDIR` with external `realpath`) injection
- Live connection abort (`drop_seq`) and graceful shutdown via `--control-file`
- Exact wire-level telemetry written atomically to `--metrics-file` (no credentials or secrets logged)
"""
from __future__ import annotations

import argparse
import asyncio
import inspect
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import stat
import sys
from typing import Any

import asyncssh
import asyncssh.sftp as sftp_mod
from asyncssh.sftp import (
    FILEXFER_TYPE_DIRECTORY,
    FILEXFER_TYPE_SYMLINK,
    SFTPAttrs,
    SFTPName,
    SFTPNoSuchFile,
    SFTPPermissionDenied,
    SFTPServer,
    SFTPServerHandler,
    SFTPVFSAttrs,
)


class Telemetry:
    def __init__(self, path: Path, profile: str, namespace_mode: str) -> None:
        self.path = path
        self.data: dict[str, Any] = {
            "server": f"AsyncSSH-{asyncssh.__version__}",
            "profile": profile,
            "namespace_mode": namespace_mode,
            "sftp_sessions": 0,
            "realpath_calls": 0,
            "statvfs_calls": 0,
            "copy_data_calls": 0,
            "copy_data_bytes": 0,
            "posix_rename_calls": 0,
            "fsync_calls": 0,
            "open_calls": 0,
            "unlink_calls": 0,
            "rmdir_calls": 0,
            "escape_intercepts": 0,
            "forced_aborts": 0,
            "sample_realpaths": [],
        }
        self.flush()

    def record_realpath(self, req: str, resp: str) -> None:
        self.data["realpath_calls"] += 1
        samples = self.data["sample_realpaths"]
        pair = {"request": req, "canonical": resp}
        if len(samples) < 24 and pair not in samples:
            samples.append(pair)
        self.flush()

    def bump(self, key: str, delta: int = 1) -> None:
        self.data[key] = int(self.data.get(key, 0)) + delta
        self.flush()

    def flush(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)


def configure_handler_extensions(profile: str, telemetry: Telemetry) -> None:
    exts: list[tuple[bytes, bytes]] = [(b"newline", b"\r\n")]
    if profile in ("all", "no_copy_no_statvfs", "bad_statvfs"):
        exts.append((b"posix-rename@openssh.com", b"1"))
    if profile in ("all", "no_copy_no_statvfs", "no_posix_rename", "bad_statvfs"):
        exts.append((b"fsync@openssh.com", b"1"))
    if profile in ("all", "no_posix_rename", "bad_statvfs"):
        exts.append((b"statvfs@openssh.com", b"2"))
        exts.append((b"fstatvfs@openssh.com", b"2"))
        exts.append((b"copy-data", b"1"))
    SFTPServerHandler._extensions = exts

    orig_init = SFTPServerHandler.__init__
    orig_copy = SFTPServerHandler._packet_handlers[b"copy-data"]

    def wrapped_init(self: SFTPServerHandler, *args: Any, **kwargs: Any) -> None:
        orig_init(self, *args, **kwargs)
        telemetry.bump("sftp_sessions")

    async def wrapped_copy(self: SFTPServerHandler, packet: Any) -> None:
        # Peek copy-data length (string read_handle, uint64 read_off, uint64 read_len, ...)
        buf = getattr(packet, "_packet", None)
        idx = int(getattr(packet, "_idx", 0))
        raw = bytes(buf[idx:]) if buf is not None else b""
        read_len = 0
        if len(raw) >= 4:
            hlen = int.from_bytes(raw[:4], "big")
            if len(raw) >= 4 + hlen + 16:
                rhandle = raw[4 : 4 + hlen]
                roff = int.from_bytes(raw[4 + hlen : 4 + hlen + 8], "big")
                read_len = int.from_bytes(raw[4 + hlen + 8 : 4 + hlen + 16], "big")
                if read_len == 0:
                    src_obj = self._file_handles.get(rhandle)
                    if src_obj is not None and hasattr(src_obj, "fileno"):
                        try:
                            read_len = max(0, os.fstat(src_obj.fileno()).st_size - roff)
                        except OSError:
                            read_len = 0
        await orig_copy(self, packet)
        telemetry.bump("copy_data_calls", 1)
        telemetry.bump("copy_data_bytes", read_len)

    SFTPServerHandler.__init__ = wrapped_init  # type: ignore[method-assign]
    SFTPServerHandler._process_copy_data = wrapped_copy  # type: ignore[method-assign]
    SFTPServerHandler._packet_handlers = dict(SFTPServerHandler._packet_handlers)
    SFTPServerHandler._packet_handlers[b"copy-data"] = wrapped_copy


class ControlledSFTPServer(SFTPServer):
    def __init__(
        self,
        chan: asyncssh.SSHServerChannel,
        storage_root: Path,
        outside_root: Path,
        profile: str,
        namespace_mode: str,
        visible_prefix: str,
        canonical_prefix: str,
        strip_leading_drive_slash: bool,
        telemetry: Telemetry,
        quarantine_mode: str = "none",
    ) -> None:
        super().__init__(chan, chroot=str(storage_root))
        self._storage_root_path = storage_root.resolve()
        self._outside_root_path = outside_root.resolve()
        self._profile = profile
        self._namespace_mode = namespace_mode
        self._visible_prefix = "/" + visible_prefix.strip("/") if visible_prefix.strip("/") else "/"
        self._canonical_prefix = "/" + canonical_prefix.strip("/") if canonical_prefix.strip("/") else "/"
        self._strip_leading_drive_slash = strip_leading_drive_slash
        self._telemetry = telemetry
        self._quarantine_mode = quarantine_mode

    def _decode_norm(self, path: bytes) -> str:
        s = path.decode("utf-8", errors="surrogateescape").replace("\\", "/")
        if not s.startswith("/"):
            s = "/" + s
        norm = posixpath.normpath(s)
        if norm.startswith("//"):
            norm = norm[1:]
        return norm

    def _is_under_visible(self, norm: str) -> bool:
        if self._visible_prefix == "/":
            return True
        return norm == self._visible_prefix or norm.startswith(self._visible_prefix + "/")

    def _escape_kind(self, norm: str) -> str | None:
        # Synthetic escape markers detected by final segment or ancestor segment
        parts = [p for p in norm.split("/") if p]
        for idx, part in enumerate(parts):
            if part == "__escape_symlink_file__":
                return "symlink_file" if idx + 1 == len(parts) else "under_symlink_file"
            if part == "__escape_symlink_dir__":
                return "symlink_dir" if idx + 1 == len(parts) else "under_symlink_dir"
            if part == "__escape_bind_dir__":
                return "bind_dir" if idx + 1 == len(parts) else "under_bind_dir"
        return None

    def _format_canonical_output(self, mapped: str) -> bytes:
        if self._strip_leading_drive_slash and len(mapped) >= 3 and mapped[0] == "/" and mapped[2] == ":":
            return mapped[1:].encode("utf-8")
        return mapped.encode("utf-8")

    def _to_host_path(self, mapped_bytes: bytes) -> Path:
        return Path(os.fsdecode(sftp_mod._to_local_path(mapped_bytes)))

    def map_path(self, path: bytes) -> bytes:
        norm = self._decode_norm(path)
        esc = self._escape_kind(norm)
        if esc is not None:
            self._telemetry.bump("escape_intercepts")
            if esc in ("bind_dir", "under_bind_dir"):
                # Point physical file lookup to outside_root so we can verify client NEVER reads/mutates it
                idx = norm.find("/__escape_bind_dir__")
                tail = norm[idx + len("/__escape_bind_dir__") :].lstrip("/")
                target = (self._outside_root_path / tail) if tail else self._outside_root_path
                return sftp_mod._from_local_path(str(target))
            raise SFTPPermissionDenied("Symbolic link escape intercepted")
        if self._namespace_mode != "standard" and not self._is_under_visible(norm):
            raise SFTPNoSuchFile("Outside configured visible SFTP namespace")
        return super().map_path(norm.encode("utf-8"))

    def realpath(self, path: bytes) -> bytes:
        norm = self._decode_norm(path)
        esc = self._escape_kind(norm)
        if esc is not None:
            self._telemetry.bump("escape_intercepts")
            outside_canon = "/volume1/__outside_escaped_target__/secret"
            if self._namespace_mode == "windows_drive_mapped":
                outside_canon = "/D:/__outside_escaped_target__/secret"
            self._telemetry.record_realpath(norm, outside_canon)
            return self._format_canonical_output(outside_canon)

        if self._namespace_mode == "standard":
            res = super().realpath(norm.encode("utf-8"))
            out = res.decode("utf-8")
            self._telemetry.record_realpath(norm, out)
            return res

        if not self._is_under_visible(norm):
            raise SFTPNoSuchFile("Outside configured visible SFTP namespace")

        # Verify physical existence when resolving existing directory/file or resolve lexically under chroot
        local_host = self._to_host_path(super().map_path(norm.encode("utf-8")))
        local_real = Path(os.path.realpath(str(local_host))).resolve()
        if local_real != self._storage_root_path and self._storage_root_path not in local_real.parents:
            outside_canon = "/volume1/__outside_physical_realpath__"
            self._telemetry.record_realpath(norm, outside_canon)
            return self._format_canonical_output(outside_canon)

        rel_from_storage = local_real.relative_to(self._storage_root_path).as_posix()
        vis_norm = "/" if rel_from_storage in ("", ".") else ("/" + rel_from_storage)
        if self._visible_prefix == "/":
            suffix = vis_norm.lstrip("/")
        else:
            if vis_norm == self._visible_prefix:
                suffix = ""
            elif vis_norm.startswith(self._visible_prefix + "/"):
                suffix = vis_norm[len(self._visible_prefix) + 1 :]
            else:
                raise SFTPNoSuchFile("Resolved path left visible namespace")

        base = self._canonical_prefix.rstrip("/")
        mapped = f"{base}/{suffix}" if suffix else (base if base else "/")
        out_bytes = self._format_canonical_output(mapped)
        self._telemetry.record_realpath(norm, out_bytes.decode("utf-8"))
        return out_bytes

    def lstat(self, path: bytes) -> SFTPAttrs | os.stat_result:
        norm = self._decode_norm(path)
        esc = self._escape_kind(norm)
        if esc in ("symlink_file", "symlink_dir"):
            self._telemetry.bump("escape_intercepts")
            return SFTPAttrs(
                type=FILEXFER_TYPE_SYMLINK,
                size=18,
                permissions=stat.S_IFLNK | 0o777,
                atime=1700000000,
                mtime=1700000000,
            )
        if esc in ("bind_dir", "under_bind_dir"):
            local_p = self._to_host_path(self.map_path(path))
            return os.lstat(local_p)
        return super().lstat(norm.encode("utf-8"))

    def stat(self, path: bytes) -> SFTPAttrs | os.stat_result:
        return self.lstat(path)

    async def scandir(self, path: bytes):  # type: ignore[override]
        norm = self._decode_norm(path)
        async for entry in super().scandir(norm.encode("utf-8")):
            name_b = entry.filename if isinstance(entry.filename, bytes) else str(entry.filename).encode("utf-8")
            name_s = name_b.decode("utf-8", errors="replace")
            if name_s == "__escape_symlink_file_marker__":
                attrs = SFTPAttrs(
                    type=FILEXFER_TYPE_SYMLINK,
                    size=18,
                    permissions=stat.S_IFLNK | 0o777,
                    atime=1700000000,
                    mtime=1700000000,
                )
                yield SFTPName(b"__escape_symlink_file__", b"lrwxrwxrwx 1 user group 18 Jan 1 00:00 __escape_symlink_file__", attrs)
            elif name_s == "__escape_symlink_dir_marker__":
                attrs = SFTPAttrs(
                    type=FILEXFER_TYPE_SYMLINK,
                    size=18,
                    permissions=stat.S_IFLNK | 0o777,
                    atime=1700000000,
                    mtime=1700000000,
                )
                yield SFTPName(b"__escape_symlink_dir__", b"lrwxrwxrwx 1 user group 18 Jan 1 00:00 __escape_symlink_dir__", attrs)
            elif name_s == "__escape_bind_dir_marker__":
                attrs = SFTPAttrs(
                    type=FILEXFER_TYPE_DIRECTORY,
                    size=0,
                    permissions=stat.S_IFDIR | 0o755,
                    atime=1700000000,
                    mtime=1700000000,
                )
                yield SFTPName(b"__escape_bind_dir__", b"drwxr-xr-x 1 user group 0 Jan 1 00:00 __escape_bind_dir__", attrs)
            else:
                yield entry

    def statvfs(self, path: bytes) -> SFTPVFSAttrs:
        self._telemetry.bump("statvfs_calls")
        if self._profile == "bad_statvfs":
            # Deliberately invalid geometry: bavail > blocks
            return SFTPVFSAttrs(
                bsize=4096,
                frsize=4096,
                blocks=100,
                bfree=50,
                bavail=999,
                files=1000,
                ffree=500,
                favail=500,
                fsid=1,
                flags=0,
                namemax=255,
            )
        local_p = self._to_host_path(self.map_path(path))
        usage = shutil.disk_usage(local_p if local_p.exists() else self._storage_root_path)
        frsize = 4096
        blocks = usage.total // frsize
        bfree = usage.free // frsize
        return SFTPVFSAttrs(
            bsize=frsize,
            frsize=frsize,
            blocks=blocks,
            bfree=bfree,
            bavail=bfree,
            files=1_000_000,
            ffree=500_000,
            favail=500_000,
            fsid=0x29535348,
            flags=0,
            namemax=255,
        )

    def rename(self, oldpath: bytes, newpath: bytes) -> None:
        if self._quarantine_mode == "none":
            return super().rename(oldpath, newpath)
        old = self._decode_norm(oldpath)
        new = self._decode_norm(newpath)
        quarantine = bool(re.fullmatch(r'/direct/files/[.]cloudsync-upload-[0-9a-f]{32}-quarantine', new))
        probe = bool(re.fullmatch(r'/direct/[.]cloudsync-direct/rename-probe-[0-9a-f]{32}/(?:occupied|moved)', new))
        if not quarantine and not probe:
            return super().rename(oldpath, newpath)
        injected = False
        if quarantine and self._quarantine_mode == "collision":
            # Deliberately occupy only this operation-owned synthetic sibling.
            # Still call the real standard AsyncSSH rename implementation,
            # never simulate the return status or replace an existing file.
            target = self._to_host_path(self.map_path(newpath)).resolve()
            assert target.parent == (self._storage_root_path / 'direct' / 'files').resolve()
            if not target.exists():
                with target.open('xb') as stream:
                    stream.write(b'owned quarantine collision sentinel')
                injected = True
        source = self._to_host_path(self.map_path(oldpath)).resolve()
        target = self._to_host_path(self.map_path(newpath)).resolve()
        assert self._storage_root_path in source.parents and self._storage_root_path in target.parents
        def owned_hash(path: Path) -> str | None:
            if not path.exists():
                return None
            assert path.is_file() and not path.is_symlink() and path.stat().st_size <= 1024 * 1024
            return hashlib.sha256(path.read_bytes()).hexdigest()
        record = dict(old=old, new=new, quarantine=quarantine, probe=probe,
                      collision_injected=injected, result="unknown",
                      source_before=owned_hash(source), destination_before=owned_hash(target))
        try:
            result = super().rename(oldpath, newpath)
            assert not inspect.isawaitable(result), "unexpected async rename implementation"
            record["result"] = "success"
            return result
        except Exception as exc:
            record["result"] = "rejected"
            record["error_type"] = type(exc).__name__
            record["error_errno"] = getattr(exc, "errno", None)
            record["error_winerror"] = getattr(exc, "winerror", None)
            raise
        finally:
            record["source_after"] = owned_hash(source)
            record["destination_after"] = owned_hash(target)
            self._telemetry.data.setdefault("standard_rename_events", []).append(record)
            self._telemetry.flush()

    def posix_rename(self, oldpath: bytes, newpath: bytes) -> None:
        self._telemetry.bump("posix_rename_calls")
        old_local = self._to_host_path(self.map_path(oldpath))
        new_local = self._to_host_path(self.map_path(newpath))
        os.replace(old_local, new_local)

    def fsync(self, file_obj: Any) -> None:
        self._telemetry.bump("fsync_calls")
        file_obj.flush()
        os.fsync(file_obj.fileno())

    def open(self, path: bytes, pflags: int, attrs: SFTPAttrs) -> Any:
        self._telemetry.bump("open_calls")
        return super().open(path, pflags, attrs)

    def remove(self, path: bytes) -> None:
        self._telemetry.bump("unlink_calls")
        if self._quarantine_mode != "none":
            self._telemetry.data.setdefault("ordinary_unlink_paths", []).append(self._decode_norm(path))
            self._telemetry.flush()
        return super().remove(path)

    def rmdir(self, path: bytes) -> None:
        self._telemetry.bump("rmdir_calls")
        return super().rmdir(path)


class ControlledSSHServer(asyncssh.SSHServer):
    def __init__(self, expected_user: str, expected_pass: str | None, active_conns: set[asyncssh.SSHServerConnection]) -> None:
        self._expected_user = expected_user
        self._expected_pass = expected_pass
        self._active_conns = active_conns
        self._conn: asyncssh.SSHServerConnection | None = None

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        self._active_conns.add(conn)

    def connection_lost(self, exc: Exception | None) -> None:
        if self._conn is not None:
            self._active_conns.discard(self._conn)

    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return self._expected_pass is not None

    def validate_password(self, username: str, password: str) -> bool:
        return self._expected_pass is not None and username == self._expected_user and password == self._expected_pass


async def main_async(args: argparse.Namespace) -> None:
    storage_root = Path(args.storage_root).resolve()
    outside_root = Path(args.outside_root).resolve()
    storage_root.mkdir(parents=True, exist_ok=True)
    outside_root.mkdir(parents=True, exist_ok=True)

    metrics_path = Path(args.metrics_file).resolve()
    telemetry = Telemetry(metrics_path, args.extensions, args.namespace_mode)
    configure_handler_extensions(args.extensions, telemetry)

    expected_user = os.environ[args.user_env]
    expected_pass = os.environ.get(args.pass_env) if args.pass_env else None
    active_conns: set[asyncssh.SSHServerConnection] = set()

    def sftp_factory(chan: asyncssh.SSHServerChannel) -> ControlledSFTPServer:
        return ControlledSFTPServer(
            chan=chan,
            storage_root=storage_root,
            outside_root=outside_root,
            profile=args.extensions,
            namespace_mode=args.namespace_mode,
            visible_prefix=args.visible_prefix,
            canonical_prefix=args.canonical_prefix,
            strip_leading_drive_slash=args.strip_leading_drive_slash,
            telemetry=telemetry,
            quarantine_mode=args.quarantine_mode,
        )

    server_kwargs: dict[str, Any] = {
        "host": "127.0.0.1",
        "port": args.port,
        "server_host_keys": [args.host_key],
        "sftp_factory": sftp_factory,
        "sftp_version": 3,
    }
    if args.authorized_keys:
        server_kwargs["authorized_client_keys"] = args.authorized_keys

    acceptor = await asyncssh.create_server(
        lambda: ControlledSSHServer(expected_user, expected_pass, active_conns),
        **server_kwargs,
    )
    sockets = acceptor.sockets
    bound_port = sockets[0].getsockname()[1] if sockets else args.port
    if args.ready_file:
        Path(args.ready_file).write_text(json.dumps({"port": bound_port, "pid": os.getpid()}), encoding="utf-8")

    control_path = Path(args.control_file).resolve() if args.control_file else None
    last_drop_seq = 0
    try:
        while True:
            await asyncio.sleep(0.08)
            if control_path and control_path.exists():
                try:
                    ctrl = json.loads(control_path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                drop_seq = int(ctrl.get("drop_seq", 0))
                if drop_seq > last_drop_seq:
                    last_drop_seq = drop_seq
                    snap = list(active_conns)
                    for c in snap:
                        try:
                            c.abort()
                            telemetry.bump("forced_aborts")
                        except Exception:
                            pass
                if ctrl.get("shutdown"):
                    for c in list(active_conns):
                        try:
                            c.abort()
                        except Exception:
                            pass
                    break
    finally:
        acceptor.close()
        await acceptor.wait_closed()
        telemetry.flush()


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--host-key", required=True)
    p.add_argument("--authorized-keys", default="")
    p.add_argument("--user-env", required=True)
    p.add_argument("--pass-env", default="")
    p.add_argument("--storage-root", required=True)
    p.add_argument("--outside-root", required=True)
    p.add_argument("--metrics-file", required=True)
    p.add_argument("--ready-file", default="")
    p.add_argument("--control-file", default="")
    p.add_argument(
        "--extensions",
        choices=("all", "no_copy_no_statvfs", "no_posix_rename", "bad_statvfs"),
        default="all",
    )
    p.add_argument(
        "--namespace-mode",
        choices=("standard", "synology_volume1", "windows_drive_mapped"),
        default="standard",
    )
    p.add_argument("--visible-prefix", default="/")
    p.add_argument("--canonical-prefix", default="/")
    p.add_argument("--strip-leading-drive-slash", action="store_true")
    p.add_argument("--quarantine-mode", choices=("none", "observe", "collision"), default="none")
    return p.parse_args()


if __name__ == "__main__":
    asyncio.run(main_async(parse_args()))
