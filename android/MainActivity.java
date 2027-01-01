package org.arkret.inkson;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.view.WindowInsets;
import android.webkit.*;
import android.widget.Button;
import android.widget.LinearLayout;
import java.io.IOException;
import java.net.URLConnection;

public final class MainActivity extends Activity {
    private static final String HOST = "appassets.androidplatform.net";
    private static final String CALLBACK = "https://" + HOST + "/auth/callback";
    private LinearLayout layout;
    private WebView web;
    private WebView login;
    private Button cancel;
    private Updates updates;

    private static boolean local(Uri uri) {
        return "https".equals(uri.getScheme()) && HOST.equals(uri.getAuthority());
    }

    private static String mime(String path) {
        if (path.endsWith(".wasm")) return "application/wasm";
        if (path.endsWith(".js")) return "text/javascript";
        if (path.endsWith(".css")) return "text/css";
        if (path.endsWith(".svg")) return "image/svg+xml";
        if (path.endsWith(".woff2")) return "font/woff2";
        String type = URLConnection.guessContentTypeFromName(path);
        return type == null ? "application/octet-stream" : type;
    }

    private WebView browser() {
        WebView view = new WebView(this);
        WebSettings settings = view.getSettings();
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setDomStorageEnabled(true);
        settings.setJavaScriptEnabled(true);
        return view;
    }

    private void closeLogin() {
        if (login == null) return;
        layout.removeView(login);
        login.destroy();
        login = null;
        cancel.setVisibility(Button.GONE);
        web.setVisibility(WebView.VISIBLE);
    }

    // Keep remote pages out of the app WebView. Inkson checks OIDC state and PKCE.
    private void openLogin(Uri authorize) {
        if (login != null) return;
        login = browser();
        web.setVisibility(WebView.GONE);
        cancel.setVisibility(Button.VISIBLE);
        layout.addView(login, new LinearLayout.LayoutParams(-1, 0, 1));
        login.setWebViewClient(new WebViewClient() {
            @Override public void onPageStarted(WebView view, String url, android.graphics.Bitmap icon) {
                cancel.setText("×   " + Uri.parse(url).getHost());
            }

            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (!"https".equals(uri.getScheme())) return true;
                if (!local(uri)) return false;
                if (request.isForMainFrame() && "/auth/callback".equals(uri.getPath())
                        && authorize.getQueryParameter("state").equals(uri.getQueryParameter("state"))) {
                    view.post(() -> {
                        if (login != view) return;
                        closeLogin();
                        web.loadUrl(uri.toString());
                    });
                }
                return true;
            }
        });
        login.loadUrl(authorize.toString());
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setOnApplyWindowInsetsListener((view, insets) -> {
            android.graphics.Insets edges = insets.getInsets(WindowInsets.Type.systemBars()
                | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            view.setPadding(edges.left, edges.top, edges.right, edges.bottom);
            return WindowInsets.CONSUMED;
        });
        cancel = new Button(this);
        cancel.setVisibility(Button.GONE);
        cancel.setOnClickListener(view -> closeLogin());
        layout.addView(cancel);
        updates = new Updates(this);
        web = browser();
        layout.addView(web, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(layout);
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (!request.isForMainFrame() || local(uri)) return false;
                if ("https".equals(uri.getScheme()) && uri.getHost() != null
                        && CALLBACK.equals(uri.getQueryParameter("redirect_uri"))
                        && "code".equals(uri.getQueryParameter("response_type"))
                        && uri.getQueryParameter("state") != null) {
                    openLogin(uri);
                }
                return true;
            }

            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (!local(uri)) return request.isForMainFrame() ? missing() : null;
                String path = uri.getPath();
                if ("/inkson-update".equals(path)) return updates.handle(request);
                if (path == null || !path.startsWith("/") || path.contains("..") || path.contains("\\")) {
                    return missing();
                }
                if (path.equals("/") || path.equals("/auth/callback")) path = "/index.html";
                try {
                    return new WebResourceResponse(mime(path), null, getAssets().open(path.substring(1)));
                } catch (IOException absent) {
                    return missing();
                }
            }

            private WebResourceResponse missing() {
                return new WebResourceResponse("text/plain", "UTF-8", 404, "Not Found", null, null);
            }
        });
        web.loadUrl("https://" + HOST + "/");
    }

    @Override protected void onDestroy() {
        closeLogin();
        updates.close();
        layout.removeView(web);
        web.destroy();
        super.onDestroy();
    }
}
