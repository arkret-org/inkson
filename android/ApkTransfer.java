package org.arkret.inkson;

import java.io.*;
import java.net.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/** Stream into private storage. Each request has an independent file position. */
final class ApkTransfer {
    final long size;
    final String digest;
    final URL url;
    final int parallel;
    final AtomicLong received = new AtomicLong();
    private final Set<HttpURLConnection> active = new HashSet<>();
    private volatile boolean cancelled;

    ApkTransfer(URL url, long size, String digest, int parallel) throws IOException {
        if (size < 1 || size > 1073741824L || !digest.matches("[0-9a-f]{64}")
                || !(parallel == 1 || parallel == 2 || parallel == 4 || parallel == 8)) {
            throw new IOException("Invalid release");
        }
        this.url = url;
        this.size = size;
        this.digest = digest;
        this.parallel = (int) Math.min(size, parallel);
    }

    static HttpURLConnection connect(URL url) throws IOException {
        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setConnectTimeout(12000);
        c.setReadTimeout(30000);
        c.setUseCaches(false);
        c.setRequestProperty("User-Agent", "Inkson-Android");
        c.setRequestProperty("Accept-Encoding", "identity");
        return c;
    }

    synchronized void cancel() {
        cancelled = true;
        for (HttpURLConnection c : active) c.disconnect();
    }

    boolean matches(File file) throws Exception {
        if (!file.isFile() || file.length() != size) return false;
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[65536];
            for (int n; (n = in.read(buffer)) >= 0;) {
                if (cancelled) throw new InterruptedIOException();
                hash.update(buffer, 0, n);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : hash.digest()) hex.append(String.format(Locale.ROOT, "%02x", b));
        return digest.contentEquals(hex);
    }

    void download(File file) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(parallel);
        List<Future<?>> rest = new ArrayList<>();
        try {
            long end = size / parallel;
            receive(file, 0, end, () -> {
                for (int i = 1; i < parallel; i++) {
                    long start = size * i / parallel;
                    long stop = size * (i + 1) / parallel;
                    rest.add(pool.submit(() -> {
                        receive(file, start, stop, null);
                        return null;
                    }));
                }
            });
            for (Future<?> task : rest) task.get();
            if (cancelled || !matches(file)) throw new IOException("Invalid APK checksum");
        } catch (Exception failure) {
            cancel();
            throw failure;
        } finally {
            pool.shutdownNow();
        }
    }

    private void receive(File file, long start, long end, Runnable launch) throws IOException {
        HttpURLConnection c = connect(url);
        synchronized (this) {
            if (cancelled) throw new InterruptedIOException();
            active.add(c);
        }
        try {
            String range = start + "-" + (end - 1);
            if (parallel > 1) c.setRequestProperty("Range", "bytes=" + range);
            int code = c.getResponseCode();
            if (code == 200 && start == 0) {
                end = size;
            } else if (parallel > 1 && code == 206 &&
                    ("bytes " + range + "/" + size).equals(c.getHeaderField("Content-Range"))) {
                if (launch != null) launch.run();
            } else {
                throw new IOException("Unexpected range");
            }
            long length = c.getContentLengthLong();
            if (length >= 0 && length != end - start) throw new IOException("Unexpected size");
            try (InputStream in = c.getInputStream(); RandomAccessFile out = new RandomAccessFile(file, "rw")) {
                out.seek(start);
                byte[] buffer = new byte[65536];
                for (int n; (n = in.read(buffer)) >= 0;) {
                    if (cancelled || start + n > end) throw new InterruptedIOException();
                    out.write(buffer, 0, n);
                    start += n;
                    received.addAndGet(n);
                }
                if (start != end) throw new EOFException();
            }
        } finally {
            synchronized (this) { active.remove(c); }
            c.disconnect();
        }
    }
}
