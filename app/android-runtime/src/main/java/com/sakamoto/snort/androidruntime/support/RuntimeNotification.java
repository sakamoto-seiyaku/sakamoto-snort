package com.sakamoto.snort.androidruntime.support;

import android.app.Notification;
import android.content.Context;
import android.os.Build;

import com.sakamoto.snort.androidruntime.RuntimeSnapshot;

public final class RuntimeNotification {
    private RuntimeNotification() {}

    public static Notification build(Context context, String channelId, RuntimeSnapshot value) {
        String text = "Protection " + value.state;
        if (!value.errorCode.isEmpty()) {
            text += ": " + value.errorCode;
        }
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(context, channelId) : new Notification.Builder(context);
        return builder.setContentTitle("Sakamoto protection").setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setOngoing(value.isActive()).setCategory(Notification.CATEGORY_SERVICE).build();
    }
}
