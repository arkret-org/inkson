package org.arkret.inkson;

import android.app.Activity;
import android.content.*;
import android.content.pm.*;
import android.net.Uri;
import android.provider.Settings;
import android.webkit.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

final class Updates {
    private static final String APP = "org.arkret.inkson";
    private static final String API = "https://api.github.com/repos/arkret-org/inkson/releases/latest";
    private static final String BASE = "https://github.com/arkret-org/inkson/releases/download/";
    private static final String VERSION = "[0-9]{1,4}\\.[0-9]{1,3}\\.[0-9]{1,3}";
    private final Activity activity;
    private final SharedPreferences settings;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private long serial;
    private ApkTransfer current;
    private String result;
    private volatile boolean closed;

    Updates(Activity activity) {
        this.activity = activity;
        settings = activity.getSharedPreferences("updates", Context.MODE_PRIVATE);
    }

    // Only the local app WebView handles this route. Cross-origin preflight is
    // denied and ordinary forms, frames and links cannot set the custom header.
    WebResourceResponse handle(WebResourceRequest request) {
        if (closed || request.isForMainFrame() || !"GET".equals(request.getMethod())) return reply(403, "");
        String command = null;
        for (Map.Entry<String,String> entry : request.getRequestHeaders().entrySet()) {
            if ("X-Inkson-Update".equalsIgnoreCase(entry.getKey())) command = entry.getValue();
            if ("Origin".equalsIgnoreCase(entry.getKey())
                    && !"https://appassets.androidplatform.net".equals(entry.getValue())) return reply(403, "");
        }
        if (command == null || command.length() > 512) return reply(403, "");
        try {
            if (!APP.equals(activity.getPackageName())) {
                return command.equals("init") ? reply(200, "preview") : reply(403, "");
            }
            if (command.equals("init")) return reply(200, settings.getString("preferences", "{}"));
            if (command.startsWith("save ")) {
                boolean saved = settings.edit().putString("preferences", command.substring(5)).commit();
                return reply(saved ? 200 : 500, "");
            }
            if (command.equals("latest")) return metadata(API, 2 * 1024 * 1024);
            if (command.startsWith("checksum ")) {
                String name = command.substring(9);
                if (!name.matches("inkson-" + VERSION + "-android-universal\\.apk\\.sha256")) return reply(400, "");
                return metadata(BASE + "v" + name.split("-")[1] + "/" + name, 512);
            }
            if (command.equals("cancel")) {
                cancel();
                return reply(200, "");
            }
            if (command.startsWith("progress ")) return progress(Long.parseLong(command.substring(9)));
            String[] fields = command.split(" ");
            if (fields.length != 5 || !fields[1].matches("v" + VERSION)) return reply(400, "");
            String version = fields[1].substring(1);
            URL url = new URL(BASE + fields[1] + "/inkson-" + version + "-android-universal.apk");
            ApkTransfer transfer = new ApkTransfer(url, Long.parseLong(fields[2]), fields[3], Integer.parseInt(fields[4]));
            if (fields[0].equals("start")) return start(transfer, version);
            File apk = UpdateProvider.file(activity);
            if (!transfer.matches(apk) || !validPackage(apk, version)) return reply(200, "invalid");
            if (fields[0].equals("cached")) return reply(200, "ready");
            if (fields[0].equals("open") && !closed) return install();
            return reply(400, "");
        } catch (Exception e) {
            return reply(500, "");
        }
    }

    private static WebResourceResponse metadata(String url, int limit) throws IOException {
        HttpURLConnection c = ApkTransfer.connect(new URL(url));
        try {
            if (c.getResponseCode() != 200) return reply(c.getResponseCode() == 404 ? 404 : 502, "");
            try (InputStream in = c.getInputStream()) {
                ByteArrayOutputStream data = new ByteArrayOutputStream();
                byte[] buffer = new byte[8192];
                for (int n; (n = in.read(buffer)) >= 0;) {
                    if (data.size() + n > limit) throw new IOException("Metadata too large");
                    data.write(buffer, 0, n);
                }
                return reply(200, data.toString("UTF-8"));
            }
        } finally {
            c.disconnect();
        }
    }

    private synchronized WebResourceResponse start(ApkTransfer transfer, String version) {
        if (closed) return reply(409, "");
        cancel();
        current = transfer;
        result = null;
        serial++;
        executor.execute(() -> {
            File tmp = null;
            try {
                tmp = File.createTempFile("update-", ".apk", activity.getCacheDir());
                transfer.download(tmp);
                if (!validPackage(tmp, version)) throw new IOException("Package mismatch");
                synchronized (this) {
                    if (current != transfer || closed) return;
                    Files.move(tmp.toPath(), UpdateProvider.file(activity).toPath(),
                            StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                    result = "ready";
                }
            } catch (Exception failure) {
                synchronized (this) {
                    if (current == transfer) result = "failed";
                }
            } finally {
                if (tmp != null) tmp.delete();
            }
        });
        return reply(200, Long.toString(serial));
    }

    private synchronized WebResourceResponse progress(long job) {
        if (current == null || job != serial) return reply(409, "");
        return reply(200, result == null ? Long.toString(current.received.get()) : result);
    }

    private boolean validPackage(File file, String version) throws Exception {
        PackageManager pm = activity.getPackageManager();
        PackageInfo installed = pm.getPackageInfo(APP, PackageManager.GET_SIGNING_CERTIFICATES);
        PackageInfo next = pm.getPackageArchiveInfo(file.getAbsolutePath(), PackageManager.GET_SIGNING_CERTIFICATES);
        if (next == null || !APP.equals(next.packageName) || !version.equals(next.versionName)
                || next.getLongVersionCode() <= installed.getLongVersionCode()
                || installed.signingInfo == null || next.signingInfo == null) return false;
        Signature[] signers = installed.signingInfo.getApkContentsSigners();
        return signers.length > 0 && Arrays.equals(signers, next.signingInfo.getApkContentsSigners());
    }

    private WebResourceResponse install() throws Exception {
        boolean allowed = activity.getPackageManager().canRequestPackageInstalls();
        Intent intent = allowed
                ? new Intent(Intent.ACTION_VIEW).setDataAndType(UpdateProvider.URI, UpdateProvider.MIME)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                : new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + APP));
        FutureTask<Void> launch = new FutureTask<>(() -> {
            if (closed || !activity.hasWindowFocus()) throw new IllegalStateException();
            activity.startActivity(intent);
            return null;
        });
        activity.runOnUiThread(launch);
        try { launch.get(5, TimeUnit.SECONDS); }
        finally { launch.cancel(false); }
        return reply(200, allowed ? "opened" : "permission");
    }

    private static WebResourceResponse reply(int code, String text) {
        return new WebResourceResponse("text/plain", "UTF-8", code, code == 200 ? "OK" : "Error",
                Collections.singletonMap("Cache-Control", "no-store"),
                new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
    }

    private synchronized void cancel() {
        if (current != null) current.cancel();
        current = null;
    }

    void close() {
        closed = true;
        executor.shutdownNow();
        // Disconnect may block while the network stack drains a response.
        new Thread(this::cancel, "inkson-update-close").start();
    }
}
