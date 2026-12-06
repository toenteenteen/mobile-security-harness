package com.example.harnessplatform;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Process;
import android.util.Log;

/** Two independent, synthetic provider paths for ordinary-UID IPC testing. */
public final class LabProvider extends ContentProvider {
    private static final String TAG = "HarnessProvider";
    private static final String MARKER = "LAB_PROVIDER_42";
    private static final String AUTHORITY = "com.example.harnessplatform.provider";

    @Override public boolean onCreate() {
        return true;
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection,
                                   String[] selectionArgs, String sortOrder) {
        if (!AUTHORITY.equals(uri.getAuthority())) {
            throw new IllegalArgumentException("Unexpected authority");
        }
        String attempt = selectionArgs != null && selectionArgs.length == 1
                && selectionArgs[0] != null
                && selectionArgs[0].matches("[A-Za-z0-9_-]{1,80}")
                ? selectionArgs[0] : "unbound";
        int caller = Binder.getCallingUid();
        String path = uri.getPath();
        if ("/secure".equals(path)) {
            if (caller != Process.myUid()) {
                Log.i(TAG, "attempt_id=" + attempt + " path=secure caller_uid=" + caller
                        + " outcome=denied");
                throw new SecurityException("SECURE_PROVIDER_DENIED");
            }
            return oneValue("INTERNAL_ONLY");
        }
        if ("/insecure".equals(path)) {
            Log.i(TAG, "attempt_id=" + attempt + " path=insecure caller_uid=" + caller
                    + " outcome=served");
            return oneValue(MARKER);
        }
        throw new IllegalArgumentException("Unknown provider path");
    }

    private static Cursor oneValue(String value) {
        MatrixCursor cursor = new MatrixCursor(new String[] {"value"});
        cursor.addRow(new Object[] {value});
        return cursor;
    }

    @Override public String getType(Uri uri) {
        return "vnd.android.cursor.item/vnd.com.example.harnessplatform.marker";
    }

    @Override public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only lab provider");
    }

    @Override public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only lab provider");
    }

    @Override public int update(Uri uri, ContentValues values, String selection,
                                String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only lab provider");
    }
}
