// SPDX-License-Identifier: Apache-2.0
package org.example.kernelsu.ciprobe;

import android.app.Activity;
import android.os.Bundle;
import android.os.Process;
import android.widget.TextView;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.concurrent.TimeUnit;

/** An ordinary app UID invokes the real su path before and after Manager policy changes. */
public final class MainActivity extends Activity {
    private static String read(InputStream stream) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] bytes = new byte[4096];
        int count;
        while ((count = stream.read(bytes)) != -1) {
            if (out.size() + count > 65536) throw new IllegalStateException("probe output exceeded limit");
            out.write(bytes, 0, count);
        }
        return out.toString("UTF-8").trim();
    }

    @Override public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView text = new TextView(this);
        text.setText("KSU CI Probe is running");
        setContentView(text);
        String phase = getIntent().getStringExtra("phase");
        if (phase == null || !phase.matches("before|allowed|revoked")) phase = "before";
        final String selectedPhase = phase;
        new Thread(() -> {
            JSONObject result = new JSONObject();
            try {
                result.put("phase", selectedPhase);
                result.put("caller_uid", Process.myUid());
                result.put("caller_context", read(new java.io.FileInputStream("/proc/self/attr/current")));
                try {
                    java.lang.Process child = new ProcessBuilder("/system/bin/su", "-c",
                        "id; id -Z; getenforce").redirectErrorStream(true).start();
                    if (!child.waitFor(45, TimeUnit.SECONDS)) {
                        child.destroyForcibly();
                        throw new IllegalStateException("su timed out");
                    }
                    result.put("exit_code", child.exitValue());
                    result.put("output", read(child.getInputStream()));
                } catch (java.io.IOException error) {
                    result.put("exit_code", -1);
                    result.put("output", error.toString());
                }
                String output = result.getString("output");
                result.put("root", result.getInt("exit_code") == 0 && output.contains("uid=0(root)"));
                result.put("status", "completed");
            } catch (Exception error) {
                try { result.put("status", "error").put("error", error.toString()); } catch (Exception ignored) { }
            }
            try {
                File temp = new File(getFilesDir(), selectedPhase + ".tmp");
                try (FileOutputStream stream = new FileOutputStream(temp)) {
                    stream.write(result.toString(2).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
                if (!temp.renameTo(new File(getFilesDir(), selectedPhase + ".json"))) {
                    throw new IllegalStateException("probe result rename failed");
                }
                runOnUiThread(() -> text.setText(result.toString()));
            } catch (Exception error) {
                android.util.Log.e("KsuCiProbe", "Could not write probe result", error);
            }
        }, "ksu-ci-probe").start();
    }
}
