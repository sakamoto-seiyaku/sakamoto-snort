package com.sakamoto.snort.androidruntime;

import android.content.SharedPreferences;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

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
    private final Function<Boolean, WorkerCpuPlacement.Recommendation> recommender;
    private final Function<WorkerCpuPlacement, Integer> fallbackTunIoPicker;
    private final Supplier<int[]> allowedCpusSupplier;

    WorkerPlacementPreferences(SharedPreferences preferences) {
        this(preferences, WorkerCpuPlacement::recommendForCurrentProcess,
                WorkerCpuPlacement::recommendTunIoExcludingForCurrentProcess,
                WorkerCpuPlacement::readCurrentProcessAllowedCpus);
    }

    WorkerPlacementPreferences(SharedPreferences preferences,
                               Function<Boolean, WorkerCpuPlacement.Recommendation> recommender) {
        this(preferences, recommender, null, WorkerCpuPlacement::readCurrentProcessAllowedCpus);
    }

    WorkerPlacementPreferences(SharedPreferences preferences,
                               Function<Boolean, WorkerCpuPlacement.Recommendation> recommender,
                               Function<WorkerCpuPlacement, Integer> fallbackTunIoPicker) {
        this(preferences, recommender, fallbackTunIoPicker,
                WorkerCpuPlacement::readCurrentProcessAllowedCpus);
    }

    WorkerPlacementPreferences(SharedPreferences preferences,
                               Function<Boolean, WorkerCpuPlacement.Recommendation> recommender,
                               Function<WorkerCpuPlacement, Integer> fallbackTunIoPicker,
                               Supplier<int[]> allowedCpusSupplier) {
        this.preferences = preferences;
        this.recommender = recommender == null
                ? WorkerCpuPlacement::recommendForCurrentProcess : recommender;
        this.fallbackTunIoPicker = fallbackTunIoPicker;
        this.allowedCpusSupplier = allowedCpusSupplier == null
                ? WorkerCpuPlacement::readCurrentProcessAllowedCpus : allowedCpusSupplier;
    }

    private static boolean isMissing(String value) {
        return value == null || value.trim().isEmpty();
    }

    private int[] currentAllowedCpus() {
        int[] allowed = allowedCpusSupplier.get();
        return allowed == null ? new int[0] : allowed;
    }

    private static int parseExplicitTunIoStandalone(String value) {
        if (value == null || !value.matches("[0-9]{1,10}")) {
            throw new IllegalArgumentException("tunIoCpuId requires one decimal CPU ID");
        }
        long parsed = Long.parseLong(value);
        if (parsed == 0 || parsed >= 1024) {
            throw new IllegalArgumentException("tunIoCpuId conflicts with main-core or CPU_SETSIZE");
        }
        return (int) parsed;
    }

    WorkerCpuPlacement savedWorkers() {
        return savedWorkersOrRecommendRoot(currentAllowedCpus());
    }

    private WorkerCpuPlacement savedWorkersOrRecommendRoot(int[] allowedCpus) {
        String raw = preferences.getString("workerCpuIds", null);
        if (!isMissing(raw)) {
            try {
                WorkerCpuPlacement saved = WorkerCpuPlacement.parse(raw);
                if (saved.allCpusAllowed(allowedCpus)) {
                    return saved;
                }
            } catch (IllegalArgumentException ignored) {
                // Corrupt or offline/out-of-cpuset persisted preference: fall back
                // to fresh recommendation so implicit starts self-heal on persist().
            }
        }
        WorkerCpuPlacement.Recommendation rec = recommender.apply(false);
        return rec != null && rec.owners != null ? rec.owners : WorkerCpuPlacement.DEFAULT;
    }

    Selection select(RuntimeProfile profile, String explicitIds, String explicitTunIoCpuId,
                     boolean runtimeLive, RuntimeProfile activeProfile,
                     WorkerCpuPlacement activeWorkerPlacement, Integer activeTunIoCpuId) {
        try {
            int[] allowedCpus = currentAllowedCpus();
            WorkerCpuPlacement selection;
            Integer ioCpu = null;
            if (profile == RuntimeProfile.VPN) {
                String savedWorkersRaw = preferences.getString("workerCpuIds", null);
                String savedTunIoRaw = preferences.getString("tunIoCpuId", null);
                if (explicitIds == null && explicitTunIoCpuId == null) {
                    selection = null;
                    ioCpu = null;
                    if (!isMissing(savedWorkersRaw) && !isMissing(savedTunIoRaw)) {
                        try {
                            WorkerCpuPlacement savedW = WorkerCpuPlacement.parse(savedWorkersRaw);
                            int savedIo = savedW.parseTunIoCpuId(savedTunIoRaw);
                            if (savedW.allCpusAllowed(allowedCpus)
                                    && WorkerCpuPlacement.isCpuAllowed(savedIo, allowedCpus)) {
                                selection = savedW;
                                ioCpu = savedIo;
                            }
                        } catch (IllegalArgumentException ignored) {
                            // Corrupt, out-of-cpuset, or conflicting persisted values fall back
                            // to recommended VPN topology and self-heal on persist().
                        }
                    }
                    if (selection == null) {
                        WorkerCpuPlacement.Recommendation rec = recommender.apply(true);
                        if (rec != null && rec.owners != null && rec.tunIoCpuId != null) {
                            selection = rec.owners;
                            ioCpu = selection.parseTunIoCpuId(Integer.toString(rec.tunIoCpuId));
                        } else {
                            selection = WorkerCpuPlacement.DEFAULT;
                            ioCpu = selection.parseTunIoCpuId(null);
                        }
                    }
                } else if (explicitIds != null && explicitTunIoCpuId == null) {
                    // Explicit workers must strictly validate; pick a compatible TUN I/O CPU.
                    selection = WorkerCpuPlacement.parse(explicitIds);
                    ioCpu = pickCompatibleTunIo(selection, savedTunIoRaw, allowedCpus);
                    if (ioCpu == null) {
                        ioCpu = selection.parseTunIoCpuId(null);
                    }
                } else if (explicitIds == null) {
                    // Explicit tunIoCpuId must strictly validate; derive compatible workers
                    // from valid saved workers or VPN recommendation (never Root recommendation).
                    int parsedExplicitIo = parseExplicitTunIoStandalone(explicitTunIoCpuId);
                    selection = null;
                    if (!isMissing(savedWorkersRaw)) {
                        try {
                            WorkerCpuPlacement savedW = WorkerCpuPlacement.parse(savedWorkersRaw);
                            savedW.parseTunIoCpuId(explicitTunIoCpuId);
                            if (savedW.allCpusAllowed(allowedCpus)) {
                                selection = savedW;
                            }
                        } catch (IllegalArgumentException ignored) {
                            // Saved workers missing/corrupt/out-of-cpuset/conflicting with explicit tunIoCpuId.
                        }
                    }
                    if (selection == null) {
                        WorkerCpuPlacement.Recommendation rec = recommender.apply(true);
                        if (rec != null && rec.owners != null) {
                            WorkerCpuPlacement candidate =
                                    rec.owners.withoutCpu(parsedExplicitIo, rec.tunIoCpuId);
                            if (candidate != null) {
                                selection = candidate;
                            }
                        }
                    }
                    if (selection == null) {
                        selection = WorkerCpuPlacement.DEFAULT;
                    }
                    ioCpu = selection.parseTunIoCpuId(explicitTunIoCpuId);
                } else {
                    selection = WorkerCpuPlacement.parse(explicitIds);
                    ioCpu = selection.parseTunIoCpuId(explicitTunIoCpuId);
                }
            } else {
                selection = explicitIds == null
                        ? savedWorkersOrRecommendRoot(allowedCpus)
                        : WorkerCpuPlacement.parse(explicitIds);
            }
            // The profile-switch barrier stops the old owner before launching
            // the target profile. Allow implicit auto-recommended topology
            // differences across a profile switch, while blocking any live
            // topology change within the same profile or explicit override.
            boolean implicitProfileSwitch = profile != activeProfile
                    && explicitIds == null && explicitTunIoCpuId == null;
            if (runtimeLive && !implicitProfileSwitch
                    && (!selection.equals(activeWorkerPlacement)
                        || (profile == activeProfile
                            && !Objects.equals(ioCpu, activeTunIoCpuId)))) {
                throw new InvalidPlacement("worker_placement_requires_restart",
                        "Stop the current runtime before changing workerCpuIds");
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

    private Integer pickCompatibleTunIo(WorkerCpuPlacement selection, String savedTunIoRaw,
                                        int[] allowedCpus) {
        if (!isMissing(savedTunIoRaw)) {
            try {
                int savedIo = selection.parseTunIoCpuId(savedTunIoRaw);
                if (WorkerCpuPlacement.isCpuAllowed(savedIo, allowedCpus)) {
                    return savedIo;
                }
            } catch (IllegalArgumentException ignored) {
                // Saved tunIoCpuId conflicts with explicit workers, is out-of-cpuset, or is corrupt.
            }
        }
        WorkerCpuPlacement.Recommendation rec = recommender.apply(true);
        if (rec != null && rec.tunIoCpuId != null) {
            try {
                return selection.parseTunIoCpuId(Integer.toString(rec.tunIoCpuId));
            } catch (IllegalArgumentException ignored) {
                // Recommended tunIoCpuId overlaps explicit workers; try fallback picker.
            }
        }
        if (fallbackTunIoPicker != null) {
            Integer picked = fallbackTunIoPicker.apply(selection);
            if (picked != null) {
                try {
                    return selection.parseTunIoCpuId(Integer.toString(picked));
                } catch (IllegalArgumentException ignored) {
                    // Fallback candidate invalid; fall through to strict failure.
                }
            }
        }
        return null;
    }

    boolean persist(RuntimeProfile activeProfile, WorkerCpuPlacement activeWorkerPlacement,
                    Integer activeTunIoCpuId) {
        SharedPreferences.Editor placementEdit = preferences.edit()
                .putString("workerCpuIds", activeWorkerPlacement.encode());
        if (activeProfile == RuntimeProfile.VPN) {
            placementEdit.putString("tunIoCpuId", Integer.toString(activeTunIoCpuId));
        } else {
            // Clear any saved tunIoCpuId that conflicts with the new Root workers,
            // is outside current process allowed CPUs, or is corrupt so a subsequent
            // implicit VPN start never hits a self-inflicted CPU conflict.
            String savedTunIo = preferences.getString("tunIoCpuId", null);
            if (!isMissing(savedTunIo)) {
                try {
                    int parsedIo = activeWorkerPlacement.parseTunIoCpuId(savedTunIo);
                    if (!WorkerCpuPlacement.isCpuAllowed(parsedIo, currentAllowedCpus())) {
                        placementEdit.remove("tunIoCpuId");
                    }
                } catch (IllegalArgumentException conflictOrCorrupt) {
                    placementEdit.remove("tunIoCpuId");
                }
            }
        }
        return placementEdit.commit();
    }
}
