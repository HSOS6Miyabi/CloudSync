package com.cloudsync.wps.nio;

import com.cloudsync.wps.Wps365Exception;
import com.cloudsync.wps.model.WpsFile;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.NonReadableChannelException;
import java.nio.channels.NonWritableChannelException;
import java.nio.channels.SeekableByteChannel;
import java.util.Arrays;

/**
 * In-memory SeekableByteChannel for wps365 paths. Reads download and verify the
 * complete file; writes buffer changes and upload the complete file on close.
 * Large files are therefore held in memory by this channel.
 */
final class Wps365ByteChannel implements SeekableByteChannel {
    private final Wps365FileSystemProvider provider;
    private final Wps365Path path;
    private final Wps365FileSystemProvider.Resolved parent;
    private final WpsFile existing;
    private final boolean readable;
    private final boolean writable;
    private final boolean deleteOnClose;
    // Conservative maximum for a single Java byte array. Seek alone may
    // exceed this; a write that would materialize it fails before allocation.
    private static final int MAX_ARRAY_BYTES = Integer.MAX_VALUE - 8;
    private byte[] buf;
    private int size;
    private int pos;
    private boolean modified;
    private boolean open = true;

    Wps365ByteChannel(Wps365FileSystemProvider provider, Wps365Path path,
                      Wps365FileSystemProvider.Resolved parent, WpsFile existing, byte[] initial,
                      boolean readable, boolean writable, boolean append, boolean modified, boolean deleteOnClose) {
        this(provider, path, parent, existing, initial, readable, writable, append, modified, deleteOnClose, false);
    }

    // Only the provider's freshly downloaded, checked array (or newly created
    // empty array) is transferred here. Other internal callers retain the
    // original defensive-copy constructor contract.
    static Wps365ByteChannel fromOwnedInitial(Wps365FileSystemProvider provider, Wps365Path path,
                      Wps365FileSystemProvider.Resolved parent, WpsFile existing, byte[] initial,
                      boolean readable, boolean writable, boolean append, boolean modified, boolean deleteOnClose) {
        return new Wps365ByteChannel(provider, path, parent, existing, initial,
                readable, writable, append, modified, deleteOnClose, true);
    }

    private Wps365ByteChannel(Wps365FileSystemProvider provider, Wps365Path path,
                      Wps365FileSystemProvider.Resolved parent, WpsFile existing, byte[] initial,
                      boolean readable, boolean writable, boolean append, boolean modified, boolean deleteOnClose,
                      boolean takeOwnership) {
        this.provider = provider;
        this.path = path;
        this.parent = parent;
        this.existing = existing;
        this.readable = readable;
        this.writable = writable;
        this.deleteOnClose = deleteOnClose;
        this.buf = takeOwnership && initial.length >= 32 ? initial : Arrays.copyOf(initial, Math.max(initial.length, 32));
        this.size = initial.length;
        this.pos = append ? size : 0;
        this.modified = modified;
    }

    @Override
    public int read(ByteBuffer dst) throws IOException {
        ensureOpen();
        if (!readable) throw new NonReadableChannelException();
        if (pos >= size) return -1;
        int n = Math.min(dst.remaining(), size - pos);
        dst.put(buf, pos, n);
        pos += n;
        return n;
    }

    @Override
    public int write(ByteBuffer src) throws IOException {
        ensureOpen();
        if (!writable) throw new NonWritableChannelException();
        int n = src.remaining();
        if (n == 0) return 0;
        long end = (long) pos + n;
        if (end > MAX_ARRAY_BYTES) throw new IOException("WPS in-memory channel write exceeds its size limit");
        ensureCapacity((int) end);
        // A seek after truncate must not expose stale bytes from the old
        // backing array in the gap between the current end and the write.
        if (pos > size) Arrays.fill(buf, size, pos, (byte) 0);
        src.get(buf, pos, n);
        pos = (int) end;
        if (pos > size) size = pos;
        modified = true;
        return n;
    }

    private void ensureCapacity(int needed) {
        if (needed <= buf.length) return;
        // Widen before doubling and clamp to the array limit; no int wrap.
        int cap = (int) Math.min((long) MAX_ARRAY_BYTES, Math.max((long) buf.length * 2, needed));
        buf = Arrays.copyOf(buf, cap);
    }

    @Override
    public long position() throws IOException {
        ensureOpen();
        return pos;
    }

    @Override
    public SeekableByteChannel position(long newPosition) throws IOException {
        ensureOpen();
        if (newPosition < 0 || newPosition > Integer.MAX_VALUE) throw new IllegalArgumentException("invalid position: " + newPosition);
        this.pos = (int) newPosition;
        return this;
    }

    @Override
    public long size() throws IOException {
        ensureOpen();
        return size;
    }

    @Override
    public SeekableByteChannel truncate(long newSize) throws IOException {
        ensureOpen();
        if (!writable) throw new NonWritableChannelException();
        if (newSize < 0 || newSize > Integer.MAX_VALUE) throw new IllegalArgumentException("invalid size: " + newSize);
        if (newSize < size) {
            size = (int) newSize;
            if (pos > size) pos = size;
            modified = true;
        }
        return this;
    }

    private void ensureOpen() throws ClosedChannelException {
        if (!open) throw new ClosedChannelException();
    }

    @Override
    public boolean isOpen() {
        return open;
    }

    @Override
    public void close() throws IOException {
        if (!open) return;
        // Close is a one-shot publication boundary. Do not reset open on an
        // upload/delete exception: the remote commit may have succeeded even
        // if its response was lost, and a second close must not replay it.
        open = false;
        if (!writable) {
            if (deleteOnClose) throw new IOException("DELETE_ON_CLOSE requires a writable channel");
            return;
        }
        WpsFile uploaded = null;
        try {
            if (modified || existing == null) {
                String name = path.getFileName().toString();
                // Only publish the logical prefix, not spare capacity or
                // bytes hidden by truncate. Keep the upload snapshot separate
                // from the mutable channel buffer.
                byte[] data = Arrays.copyOf(buf, size);
                uploaded = provider.uploadChannel(path, parent, name, data, existing);
            }
            if (deleteOnClose) {
                WpsFile target = uploaded != null ? uploaded : existing;
                if (target != null) provider.deleteChannel(path, parent, target);
            }
        } catch (Wps365Exception e) {
            throw Wps365FileSystemProvider.asIOException(path, e);
        }
    }
}
