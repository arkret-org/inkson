package org.arkret.inkson;

import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.*;
import java.nio.file.Files;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

public final class ApkTransferTest {
    private static final byte[] DATA = "0123456789abcde".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final String DIGEST = "027687e87ab072c778c8f2e66177fb78c6aa19952987b97b3140b68ebd5f90ea";

    public static void main(String[] args) throws Exception {
        for (String mode : new String[]{"parallel", "fallback", "single", "wrong", "digest", "cancel"}) {
            exercise(mode);
            System.out.println(mode + " passed");
        }
    }

    private static void exercise(String mode) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ExecutorService pool = Executors.newCachedThreadPool();
        server.setExecutor(pool);
        CountDownLatch ranges = new CountDownLatch(4);
        CountDownLatch started = new CountDownLatch(1);
        AtomicInteger requests = new AtomicInteger();
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            String range = exchange.getRequestHeaders().getFirst("Range");
            try {
                if (mode.equals("parallel") || mode.equals("wrong")) {
                    String[] parts = range.substring(6).split("-");
                    int start = Integer.parseInt(parts[0]);
                    int length = Integer.parseInt(parts[1]) + 1 - start;
                    exchange.getResponseHeaders().set("Content-Range",
                            "bytes " + range.substring(6) + (mode.equals("wrong") ? "/16" : "/15"));
                    exchange.sendResponseHeaders(206, length);
                    exchange.getResponseBody().flush();
                    ranges.countDown();
                    if (!mode.equals("wrong") && !ranges.await(5, TimeUnit.SECONDS)) return;
                    exchange.getResponseBody().write(DATA, start, length);
                } else {
                    if ((range == null) != mode.equals("single")) return;
                    exchange.sendResponseHeaders(200, DATA.length);
                    started.countDown();
                    if (mode.equals("cancel")) Thread.sleep(400);
                    exchange.getResponseBody().write(DATA);
                }
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } finally {
                exchange.close();
            }
        });
        server.start();
        File file = File.createTempFile("inkson-test", ".apk");
        try {
            ApkTransfer transfer = new ApkTransfer(new URL("http://127.0.0.1:" + server.getAddress().getPort()),
                    DATA.length, mode.equals("digest") ? "0".repeat(64) : DIGEST, mode.equals("single") ? 1 : 4);
            Future<?> run = pool.submit(() -> { transfer.download(file); return null; });
            if (mode.equals("cancel")) {
                if (!started.await(5, TimeUnit.SECONDS)) throw new AssertionError();
                transfer.cancel();
            }
            boolean fail = mode.equals("wrong") || mode.equals("digest") || mode.equals("cancel");
            try {
                run.get(10, TimeUnit.SECONDS);
                if (fail || transfer.received.get() != DATA.length || !transfer.matches(file)) throw new AssertionError();
                if (requests.get() != (mode.equals("parallel") ? 4 : 1)) throw new AssertionError();
            } catch (ExecutionException error) {
                if (!fail) throw error;
            }
        } finally {
            server.stop(0);
            pool.shutdownNow();
            Files.deleteIfExists(file.toPath());
        }
    }
}
