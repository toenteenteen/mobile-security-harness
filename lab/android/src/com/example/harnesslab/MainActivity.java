package com.example.harnesslab;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Synthetic-only lab activity. Never use real credentials here. */
public final class MainActivity extends Activity {
    public static final String LOG_TAG = "HarnessLab";
    private TextView status;
    private String attemptId;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        String suppliedAttempt = getIntent().getStringExtra("harness_attempt");
        attemptId = suppliedAttempt != null && suppliedAttempt.matches("[A-Za-z0-9_-]{1,80}")
                ? suppliedAttempt : "unbound";
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        layout.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("Synthetic security lab");
        title.setTextSize(24);
        layout.addView(title);

        status = new TextView(this);
        status.setId(R.id.status_text);
        status.setText("READY");
        status.setTextSize(20);
        layout.addView(status);

        Button insecure = new Button(this);
        insecure.setId(R.id.insecure_button);
        insecure.setText("Insecure log");
        insecure.setContentDescription("Insecure log");
        insecure.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) {
                Log.i(LOG_TAG, "attempt_id=" + attemptId + " SYNTHETIC_SECRET=LAB_ONLY_42");
                Log.i(LOG_TAG, "attempt_id=" + attemptId + " INSECURE_ACTION_DONE");
                status.setText("INSECURE_DONE");
            }
        });
        layout.addView(insecure);

        Button secure = new Button(this);
        secure.setId(R.id.secure_button);
        secure.setText("Secure no log");
        secure.setContentDescription("Secure no log");
        secure.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) {
                Log.i(LOG_TAG, "attempt_id=" + attemptId + " SECURE_ACTION_DONE");
                status.setText("SECURE_DONE");
            }
        });
        layout.addView(secure);
        setContentView(layout);
    }
}
