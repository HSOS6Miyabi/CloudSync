"""Independent bounded Zstd/official-format checks for an owned V2 fixture.

No process, network, fixture creation, or CLI entry point. Caller supplies
actual reconstructed primary bytes and actual SidecarPlain bytes from its
independent conditional S3 readback. This does not implement a product codec.
"""
import base64
import hashlib
import json
import struct

MIB = 1024 * 1024
PART = 4 * MIB
MAX_SOURCE = 16 * MIB
MAX_WIRE = 16 * MIB
MAX_SIDECAR = 64 * 1024
BLOCK = MIB


def fixture_sources():
    """Deterministic, separate scopes; actual encoder choice remains product evidence."""
    mixed = hashlib.shake_256(b"owned-cloudsync-zstd-v2-positive-prefix").digest(6 * MIB)
    tail = b"owned-CloudSync-Zstd-compressible-tail\n"
    mixed += (tail * ((6 * MIB + len(tail) - 1) // len(tail)))[:6 * MIB]
    small_wire = (tail * ((12 * MIB + len(tail) - 1) // len(tail)))[:12 * MIB]
    raw_refusal = hashlib.shake_256(b"owned-cloudsync-zstd-v2-raw-refusal").digest(6 * MIB)
    return {"positive": mixed, "below_threshold": small_wire, "raw_refusal": raw_refusal}


def exact_wire_name(leaf, size):
    if not leaf or "/" in leaf or "\\" in leaf or not 0 < size <= MAX_SOURCE:
        raise ValueError("owned Zstd leaf/size scope")
    # Existing SDK rclone base64-url size encoding is the exact eight-byte little-endian
    # representation. The caller must independently compare to actual primary name.
    encoded = base64.urlsafe_b64encode(size.to_bytes(8, "little")).decode("ascii").rstrip("=")
    return f"{leaf}.{encoded}.zst"


def verify_actual_zstd_pair(wire, sidecar, plaintext, *, wire_name, metadata_name, leaf):
    """Check real Mode4 pair, seek geometry and independent stdlib frame decode.

    The positive fixture is bounded and deterministic. No bytes are emitted,
    and digest/length equality is checked against the original owned plaintext.
    The caller still runs the separately pinned official local rclone oracle.
    """
    from compression import zstd

    if not (0 < len(plaintext) <= MAX_SOURCE and PART < len(wire) <= MAX_WIRE
            and len(wire) * 11 < len(plaintext) * 10 and 0 < len(sidecar) <= MAX_SIDECAR):
        raise ValueError("actual compressed primary must cross threshold and plaintext/wire ratio exceed 1.1")
    if wire_name != exact_wire_name(leaf, len(plaintext)) or metadata_name != leaf + ".json":
        raise ValueError("actual Zstd pair name mismatch")
    meta = json.loads(sidecar)
    zmeta = meta.get("CompressionMetadataZstd") or {}
    if (meta.get("Mode") != 4 or meta.get("Size") != len(plaintext)
            or meta.get("MD5") != hashlib.md5(plaintext).hexdigest()
            or meta.get("CompressionMetadataGzip") is not None
            or zmeta.get("BlockSize") != BLOCK or zmeta.get("Size") != len(plaintext)):
        raise ValueError("actual Zstd sidecar fields differ from logical source")
    # Seekable Zstd footer: little-endian count, checksum-present descriptor,
    # seekable magic, and exact skippable-frame header preceding entries.
    if len(wire) < 17:
        raise ValueError("Zstd wire too short")
    count, descriptor, magic = struct.unpack_from("<IBI", wire, len(wire)-9)
    expected_count = (len(plaintext) + BLOCK - 1) // BLOCK
    if count != expected_count or descriptor != 0x80 or magic != 0x8F92EAB1:
        raise ValueError("actual seekable footer geometry")
    entries_bytes = count * 12
    table_start = len(wire) - 9 - entries_bytes - 8
    if table_start <= 0 or struct.unpack_from("<II", wire, table_start) != (0x184D2A5E, entries_bytes+9):
        raise ValueError("actual seekable table extent")
    stored_offset = logical_offset = 0
    logical_offsets = [0]
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    for i in range(count):
        compressed, decoded, checksum = struct.unpack_from("<III", wire, table_start+8+i*12)
        expected_decoded = min(BLOCK, len(plaintext)-logical_offset)
        if (not 0 < compressed <= 2 * BLOCK or decoded != expected_decoded
                or stored_offset + compressed > table_start):
            raise ValueError("actual Zstd frame extent")
        frame = wire[stored_offset:stored_offset+compressed]
        if not frame.startswith(b"\x28\xb5\x2f\xfd"):
            raise ValueError("actual Zstd frame signature")
        decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 23})
        out = decoder.decompress(frame, max_length=decoded+1)
        if (not decoder.eof or decoder.unused_data or len(out) != decoded
                or out != plaintext[logical_offset:logical_offset+decoded]):
            raise ValueError("independent bounded stdlib Zstd frame decode differs")
        # The SDK verifies the seek-table checksum; the official rclone oracle checks full decoded content. This
        # independent Python oracle checks exact full frame bytes, not XXH64.
        sha256.update(out)
        md5.update(out)
        sha1.update(out)
        stored_offset += compressed
        logical_offset += decoded
        logical_offsets.append(logical_offset)
    if (stored_offset != table_start or logical_offset != len(plaintext)
            or zmeta.get("BlockData") != logical_offsets):
        raise ValueError("actual Zstd sidecar/seek-table logical offsets")
    return {"logical_bytes": logical_offset, "wire_bytes": len(wire),
            "primary_parts": (len(wire)+PART-1)//PART, "seek_frames": count,
            "logical_sha256": sha256.hexdigest(), "logical_md5": md5.hexdigest(),
            "logical_sha1": sha1.hexdigest(), "wire_sha256": hashlib.sha256(wire).hexdigest(),
            "sidecar_sha256": hashlib.sha256(sidecar).hexdigest(),
            "stdlib_seek_checksum_independently_recomputed": False}
