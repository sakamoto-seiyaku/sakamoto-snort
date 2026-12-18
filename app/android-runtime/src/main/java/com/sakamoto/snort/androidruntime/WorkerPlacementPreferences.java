package com.sakamoto.snort.androidruntime;

import android.content.SharedPreferences;
import java.util.Objects;

/** Selects fixed startup placement and remembers it only after native validation. */
final class WorkerPlacementPreferences {
    static final class Selection {
        final WorkerCpuPlacement workers;
        final Integer tunIoCpuId;

        Selection(WorkerCpuPlacement workers, Integer tunIoCpuId) {
            this.workers = workers;
            this.tunIoCpuId = tunIoCpuId;
        }
    }

    static final class InvalidPlacement extends IllegalArgumentException {
        final String code;

        InvalidPlacement(String code, String message) {
            super(message);
            this.code = code;
        }
    }

    private final SharedPreferences preferences;

    WorkerPlacementPreferences(SharedPreferences preferences) {
        this.preferences = preferences;
    }

    WorkerCpuPlacement savedWorkers() {
        return WorkerCpuPlacement.parse(preferences.getString(
                "workerCpuIds", WorkerCpuPlacement.DEFAULT.encode()));
    }

    Selection select(RuntimeProfile profile, String explicitIds, String explicitTunIoCpuId,
                     boolean runtimeLive, RuntimeProfile activeProfile,
                     WorkerCpuPlacement activeWorkerPlacement, Integer activeTunIoCpuId) {
        try {
            WorkerCpuPlacement selection = explicitIds == null
                    ? savedWorkers() : WorkerCpuPlacement.parse(explicitIds);
            Integer ioCpu = null;
            if (profile == RuntimeProfile.VPN) {
                ioCpu = selection.parseTunIoCpuId(explicitTunIoCpuId == null
                        ? preferences.getString("tunIoCpuId", null) : explicitTunIoCpuId);
            }
            // The profile-switch barrier stops the old owner before launching
            // the target profile. Root has no VPN TUN I/O placement to retain.
            if (runtimeLive
                    && (!selection.equals(activeWorkerPlacement)
                        || (profile == activeProfile
                            && !Objects.equals(ioCpu, activeTunIoCpuId)))) {
                throw new InvalidPlacement("worker_placement_requires_restart", "Stop the current runtime before changing workerCpuIds");
            }
            return new Selection(selection, ioCpu);
        } catch (InvalidPlacement error) {
            throw error;
        } catch (IllegalArgumentException error) {
            throw new InvalidPlacement(profile == RuntimeProfile.VPN
                    && error.getMessage().startsWith("tunIoCpuId")
                    ? "invalid_tun_io_cpu_id" : "invalid_worker_cpu_ids", error.getMessage());
        }
    }

    boolean persist(RuntimeProfile activeProfile, WorkerCpuPlacement activeWorkerPlacement,
                    Integer activeTunIoCpuId) {
        SharedPreferences.Editor placementEdit = preferences.edit()
                .putString("workerCpuIds", activeWorkerPlacement.encode());
        if (activeProfile == RuntimeProfile.VPN)
            placementEdit.putString("tunIoCpuId", Integer.toString(activeTunIoCpuId));
        return placementEdit.commit();
    }
}
