package com.elviocard;

import android.content.SharedPreferences;
import com.facebook.react.bridge.*;
import com.elviocard.security.LocalRecords;
import java.util.*;
import java.util.concurrent.*;
import org.json.JSONObject;

/** Debug-only fictional data vault. Never return native errors or key material to JS. */
public final class VaultModule extends ReactContextBaseJavaModule implements LifecycleEventListener {
    private final ExecutorService queue = Executors.newSingleThreadExecutor();
    private final Object gate = new Object();
    private volatile long generation;
    private volatile boolean paused;
    private RecordDatabase db;
    private LocalRecords records;
    private String token;

    public VaultModule(ReactApplicationContext context) {
        super(context);
        context.addLifecycleEventListener(this);
    }
    @Override public String getName() { return "LocalVault"; }
    @Override public void onHostResume() { paused = false; }
    @Override public void onHostPause() { paused = true; lock(); }
    @Override public void onHostDestroy() { onHostPause(); }
    @Override public void invalidate() {
        getReactApplicationContext().removeLifecycleEventListener(this);
        onHostPause();
        queue.shutdown();
        super.invalidate();
    }

    private void closeVault() {
        token = null;
        if (records != null) records.close();
        records = null;
        if (db != null) db.close();
        db = null;
    }

    @ReactMethod public void lock() {
        synchronized (gate) {
            generation++;
            if (!queue.isShutdown()) queue.execute(this::closeVault);
        }
    }

    private void check(long expected) {
        if (paused || generation != expected) throw new IllegalStateException();
    }

    private String start(boolean create, String password, long expected) throws Exception {
        closeVault();
        ReactApplicationContext context = getReactApplicationContext();
        SharedPreferences prefs = context.getSharedPreferences("local-v1", 0);
        String stored = prefs.getString("vault", null);
        if (create != (stored == null)) throw new IllegalStateException();
        UUID vault = create ? UUID.randomUUID() : UUID.fromString(stored);
        db = new RecordDatabase(context, vault, create, gate, () -> check(expected));
        records = new LocalRecords(db, vault, password, create);
        synchronized (gate) {
            check(expected);
            if (create && !prefs.edit().putString("vault", vault.toString()).commit())
                throw new IllegalStateException();
            token = UUID.randomUUID().toString();
            return JSONObject.quote(token);
        }
    }

    @ReactMethod public void request(String input, Promise promise) {
        long expected = generation;
        queue.execute(() -> {
            boolean opening = false;
            try {
                check(expected);
                JSONObject req = new JSONObject(input);
                String op = req.getString("op");
                String password = req.optString("password");
                opening = op.equals("create") || op.equals("unlock");
                String result;
                if (opening) {
                    result = start(op.equals("create"), password, expected);
                } else {
                    if (token == null || !token.equals(req.getString("token"))) throw new IllegalStateException();
                    result = records.execute(op, req.optString("id"), req.optString("revision"),
                        password, req.optString("payload"));
                }
                synchronized (gate) {
                    check(expected);
                    promise.resolve(result);
                }
            } catch (Exception | LinkageError failure) {
                if (opening) closeVault();
                promise.reject("VAULT", "Vault operation failed");
            }
        });
    }
}