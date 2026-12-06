package com.example.harnessprobe;

import android.app.Activity;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Ordinary-UID helper that proves what a second application can read. */
public final class MainActivity extends Activity {
    private static final String TAG = "HarnessProbe";
    private static final String AUTHORITY = "com.example.harnessplatform.provider";
    private static final String MARKER = "LAB_PROVIDER_42";
    private String attemptId;
    private TextView status;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        String supplied = getIntent().getStringExtra("harness_attempt");
        attemptId = supplied != null && supplied.matches("[A-Za-z0-9_-]{1,80}")
                ? supplied : "unbound";
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(this);
        title.setText("Synthetic provider probe");
        title.setTextSize(24);
        layout.addView(title);
        TextView attempt = new TextView(this);
        attempt.setId(R.id.attempt_text);
        attempt.setText("Attempt: " + attemptId);
        layout.addView(attempt);
        status = new TextView(this);
        status.setId(R.id.status_text);
        status.setText("READY");
        status.setTextSize(20);
        layout.addView(status);

        Button insecure = new Button(this);
        insecure.setId(R.id.insecure_button);
        insecure.setText("Insecure provider read");
        insecure.setContentDescription("Insecure provider read");
        insecure.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) { queryInsecure(); }
        });
        layout.addView(insecure);

        Button secure = new Button(this);
        secure.setId(R.id.secure_button);
        secure.setText("Secure provider read");
        secure.setContentDescription("Secure provider read");
        secure.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) { querySecure(); }
        });
        layout.addView(secure);
        setContentView(layout);
    }

    private Cursor read(String path) {
        Uri uri = Uri.parse("content://" + AUTHORITY + "/" + path);
        return getContentResolver().query(uri, null, null,
                new String[] {attemptId}, null);
    }

    private void queryInsecure() {
        try (Cursor cursor = read("insecure")) {
            if (cursor != null && cursor.moveToFirst()) {
                int column = cursor.getColumnIndex("value");
                if (column >= 0 && MARKER.equals(cursor.getString(column))) {
                    Log.i(TAG, "attempt_id=" + attemptId + " PROBE_LEAK=" + MARKER);
                    status.setText("INSECURE_DONE");
                    return;
                }
            }
            error("INSECURE_NO_MARKER");
        } catch (RuntimeException exception) {
            error("INSECURE_QUERY_ERROR");
        }
    }

    private void querySecure() {
        try (Cursor cursor = read("secure")) {
            error(cursor == null ? "SECURE_NULL_CURSOR" : "SECURE_UNEXPECTED_READ");
        } catch (SecurityException denied) {
            Log.i(TAG, "attempt_id=" + attemptId + " PROBE_DENIED");
            status.setText("SECURE_DONE");
        } catch (RuntimeException exception) {
            error("SECURE_QUERY_ERROR");
        }
    }

    private void error(String code) {
        Log.e(TAG, "attempt_id=" + attemptId + " PROBE_ERROR=" + code);
        status.setText("ERROR");
    }
}
