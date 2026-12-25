package com.cloudsync.wps;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

/** Bound JSON/control and storage acknowledgement bodies; actual file downloads use their existing separate path. */
final class WpsControlResponse {
    static final int MAX_BYTES = 16 * 1024 * 1024;
    private WpsControlResponse() {}
    static HttpResponse.BodyHandler<byte[]> handler() { return handler(MAX_BYTES); }
    static HttpResponse.BodyHandler<byte[]> handler(int maxBytes) {
        if (maxBytes <= 0) throw new IllegalArgumentException("positive response budget required");
        return info -> new Limited(maxBytes);
    }
    private static final class Limited implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate = HttpResponse.BodySubscribers.ofByteArray();
        private final long max;
        private long received;
        private Flow.Subscription subscription;
        private boolean terminal;
        Limited(long max) { this.max = max; }
        @Override public CompletionStage<byte[]> getBody() { return delegate.getBody(); }
        @Override public void onSubscribe(Flow.Subscription s) {
            if (subscription != null) { s.cancel(); return; }
            subscription = s;
            delegate.onSubscribe(s);
        }
        @Override public void onNext(List<ByteBuffer> buffers) {
            if (terminal) return;
            for (ByteBuffer b : buffers) {
                int n = b.remaining();
                if (n > max - received) {
                    terminal = true;
                    subscription.cancel();
                    delegate.onError(new IOException("WPS control response exceeded byte budget"));
                    return;
                }
                received += n;
            }
            delegate.onNext(buffers);
        }
        @Override public void onError(Throwable error) {
            if (!terminal) { terminal = true; delegate.onError(error); }
        }
        @Override public void onComplete() {
            if (!terminal) { terminal = true; delegate.onComplete(); }
        }
    }
}