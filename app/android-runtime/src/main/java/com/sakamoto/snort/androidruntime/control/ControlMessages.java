package com.sakamoto.snort.androidruntime.control;

import android.app.Activity;
import android.os.Bundle;
import android.os.ResultReceiver;

import com.sakamoto.snort.androidruntime.RuntimeControlProtocol;
import com.sakamoto.snort.androidruntime.RuntimeProfile;

import java.nio.charset.StandardCharsets;

import org.json.JSONObject;

public final class ControlMessages {
    private ControlMessages() {}

    public static final String ACTION_ALWAYS_ON_VPN = "android.net.VpnService";

    public static boolean isSupportedAction(String action) {
        return RuntimeControlProtocol.ACTION_START.equals(action)
                || ACTION_ALWAYS_ON_VPN.equals(action)
                || RuntimeControlProtocol.ACTION_QUERY.equals(action)
                || RuntimeControlProtocol.ACTION_CONTROL_LISTEN.equals(action)
                || RuntimeControlProtocol.ACTION_STOP.equals(action)
                || RuntimeControlProtocol.ACTION_PROTECTION_PAUSE.equals(action)
                || RuntimeControlProtocol.ACTION_PROTECTION_RESUME.equals(action)
                || RuntimeControlProtocol.ACTION_PRODUCT_PROFILE_QUERY.equals(action)
                || RuntimeControlProtocol.ACTION_PRODUCT_PROFILE_SELECT.equals(action);
    }

    public static byte[] controlError(String code, String message) {
        return ("{\"outcome\":\"error\",\"error\":{\"code\":" + JSONObject.quote(code)
                + ",\"message\":" + JSONObject.quote(message) + "}}").getBytes(StandardCharsets.UTF_8);
    }

    public static String productProfileFailureCode(RuntimeProfile profile) {
        return profile == null ? "product_profile_read_failed" : "product_state_persistence_failed";
    }

    public static void replyProductProfile(ResultReceiver reply, RuntimeProfile profile,
                                           String error, String errorKey) {
        if (reply == null) return;
        Bundle values = new Bundle();
        if (error == null) {
            values.putString(RuntimeControlProtocol.EXTRA_PROFILE, profile.wireName);
        } else {
            values.putString(errorKey, error);
        }
        reply.send(error == null ? Activity.RESULT_OK : Activity.RESULT_CANCELED, values);
    }
}
