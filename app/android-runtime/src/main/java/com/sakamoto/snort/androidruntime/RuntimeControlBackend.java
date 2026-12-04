package com.sakamoto.snort.androidruntime;

import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.ResultReceiver;
import android.os.SystemClock;

/** Activity-side request adapter; RuntimeService remains the lifecycle owner. */
public class RuntimeControlBackend {
    public enum StartResult {
        ACCEPTED,
        NOTIFICATION_REQUIRED
    }

    public RuntimeSnapshot query(Context context) {
        return RuntimeStateStore.read(context.getFilesDir());
    }

    public StartResult start(Context context, RuntimeProfile profile) {
        if (!RuntimeService.notificationsReady(context)) {
            return StartResult.NOTIFICATION_REQUIRED;
        }
        return startForeground(context, requestIntent(context, RuntimeControlRequest.start(profile)));
    }

    static void applyWorkerPlacement(Intent intent, String workerCpuIds, String tunIoCpuId) {
        if (workerCpuIds != null)
            intent.putExtra(RuntimeControlProtocol.EXTRA_WORKER_CPU_IDS, workerCpuIds);
        if (tunIoCpuId != null)
            intent.putExtra(RuntimeControlProtocol.EXTRA_TUN_IO_CPU_ID, tunIoCpuId);
    }

    static StartResult startForeground(Context context, Intent intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
        return StartResult.ACCEPTED;
    }

    public void stop(Context context) {
        context.startService(requestIntent(context, RuntimeControlRequest.stop()));
    }

    public void pauseProtection(Context context) {
        context.startService(requestIntent(context, RuntimeControlRequest.pauseProtection()));
    }

    public StartResult resumeProtection(Context context) {
        if (!RuntimeService.notificationsReady(context)) {
            return StartResult.NOTIFICATION_REQUIRED;
        }
        Intent intent = requestIntent(context, RuntimeControlRequest.resumeProtection());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
        return StartResult.ACCEPTED;
    }

    public boolean queryService(Context context) {
        try {
            context.startService(requestIntent(context, RuntimeControlRequest.query()));
            return true;
        } catch (RuntimeException ignored) {
            // Query is a best-effort projection refresh. Android may reject a
            // background service start while the Activity is being resumed from
            // shell/device automation; the durable projection remains readable.
            return false;
        }
    }

    public void queryProductProfile(Context context, ResultReceiver reply) {
        context.startService(requestIntent(context, RuntimeControlRequest.queryProductProfile())
                .putExtra(RuntimeControlProtocol.EXTRA_PROFILE_REPLY, reply));
    }

    public void selectProductProfile(Context context, RuntimeProfile profile, ResultReceiver reply) {
        context.startService(requestIntent(context, RuntimeControlRequest.selectProductProfile(profile))
                .putExtra(RuntimeControlProtocol.EXTRA_PROFILE_REPLY, reply));
    }

    public void setNetworkGate(Context context, ApplicationSubjectId subjectId,
                               NetworkContextId networkContext,
                               boolean blocked) {
        context.startService(requestIntent(context,
                RuntimeControlRequest.setNetworkGate(subjectId, networkContext, blocked)));
    }

    public void querySni(Context context, String nonce, int worker, int slot, long incarnation) {
        Intent intent = new Intent(context, RuntimeService.class)
                .setAction(RuntimeControlProtocol.ACTION_SNI_QUERY)
                .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, RuntimeControlProtocol.VERSION)
                .putExtra("sniNonce", nonce).putExtra("sniWorker", worker)
                .putExtra("sniSlot", slot).putExtra("sniIncarnation", incarnation);
        context.startService(intent);
    }

    public void completeRuleConfig(Context context, int operation, long expectedSaved, String text) {
        long[] rules = operation == 4 ? RuleConfiguration.dnsWire(text) : RuleConfiguration.completeWire(text);
        context.startService(new Intent(context, RuntimeService.class)
                .setAction(RuntimeControlProtocol.ACTION_COMPLETE_RULE_CONFIG)
                .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, RuntimeControlProtocol.VERSION)
                .putExtra(RuntimeControlProtocol.EXTRA_ACTION, RuntimeControlProtocol.ACTION_COMPLETE_RULE_CONFIG)
                .putExtra("ruleOperation", operation).putExtra("expectedSavedRevision", expectedSaved)
                .putExtra("completeRules", rules));
    }

    public void ruleImport(Context context, String nonce, int operation, long expectedSaved) {
        context.startService(new Intent(context, RuntimeService.class)
                .setAction(RuntimeControlProtocol.ACTION_RULE_IMPORT)
                .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, RuntimeControlProtocol.VERSION)
                .putExtra(RuntimeControlProtocol.EXTRA_ACTION, RuntimeControlProtocol.ACTION_RULE_IMPORT)
                .putExtra("ruleImportNonce", nonce).putExtra("ruleOperation", operation)
                .putExtra("expectedSavedRevision", expectedSaved));
    }

    public void observationQuery(Context context, String nonce, int operation) {
        observationQuery(context, nonce, operation, 0);
    }

    public void observationQuery(Context context, String nonce, int operation, int cursor) {
        Intent intent = new Intent(context, RuntimeService.class)
                .setAction(RuntimeControlProtocol.ACTION_OBSERVATION_QUERY)
                .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, RuntimeControlProtocol.VERSION)
                .putExtra(RuntimeControlProtocol.EXTRA_ACTION, RuntimeControlProtocol.ACTION_OBSERVATION_QUERY)
                .putExtra("observationNonce", nonce)
                .putExtra(RuntimeControlProtocol.EXTRA_OBSERVATION_CURSOR, cursor);
        if (RuntimeDebugFaultHooks.ENABLE_TEST_FAULTS) {
            RuntimeDebugFaultHooks.writeObservationOperation(intent, operation);
        }
        context.startService(intent);
    }

    public void ruleConfig(Context context, int operation, long expectedSaved, RuleConfiguration.Rule rule) {
        context.startService(new Intent(context, RuntimeService.class)
                .setAction(RuntimeControlProtocol.ACTION_RULE_CONFIG)
                .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, RuntimeControlProtocol.VERSION)
                .putExtra(RuntimeControlProtocol.EXTRA_ACTION, RuntimeControlProtocol.ACTION_RULE_CONFIG)
                .putExtra("ruleOperation", operation).putExtra("expectedSavedRevision", expectedSaved)
                .putExtra("ruleFields", rule.toWire()));
    }

    static Intent requestIntent(Context context, RuntimeControlRequest request) {
        Intent intent = new Intent(context, RuntimeService.class)
                .setAction(request.action.wireName)
                .putExtra(RuntimeControlProtocol.EXTRA_PROTOCOL_VERSION, request.protocolVersion)
                .putExtra(RuntimeControlProtocol.EXTRA_ACTION, request.action.wireName)
                .putExtra(RuntimeControlProtocol.EXTRA_REQUEST_ID, request.requestId)
                .putExtra(RuntimeControlProtocol.EXTRA_REQUEST_TIME_MILLIS,
                        SystemClock.elapsedRealtime());
        if (request.profile != null) {
            intent.putExtra(RuntimeControlProtocol.EXTRA_PROFILE, request.profile.wireName);
        }
        if (request.applicationSubjectId != null) {
            intent.putExtra(RuntimeControlProtocol.EXTRA_APPLICATION_SUBJECT,
                    request.applicationSubjectId.encode());
        }
        if (request.networkContext != null) {
            intent.putExtra(RuntimeControlProtocol.EXTRA_NETWORK_CONTEXT,
                    request.networkContext.wireName);
            intent.putExtra(RuntimeControlProtocol.EXTRA_NETWORK_GATE_BLOCKED,
                    request.networkGateBlocked);
        }
        return intent;
    }
}
