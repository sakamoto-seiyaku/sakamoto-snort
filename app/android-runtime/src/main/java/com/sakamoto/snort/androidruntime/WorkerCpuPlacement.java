package com.sakamoto.snort.androidruntime;

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Startup-only ordered owner placement. CPU IDs never identify packet/flow owners. */
public final class WorkerCpuPlacement {
    public static final class NativeStartupFailure {
        public final String code;
        public final String message;

        private NativeStartupFailure(String code, String message) {
            this.code = code;
            this.message = message;
        }
    }

    /** Preserve a bounded VPP placement rejection before startup cleanup removes its log. */
    public static NativeStartupFailure nativeStartupFailure(String stdout, Integer tunIoCpuId) {
        if (stdout == null) return null;
        for (String line : stdout.split("\\R")) {
            int marker = line.indexOf("cpu_config: ");
            if (marker < 0) continue;
            String detail = line.substring(marker + "cpu_config: ".length()).trim();
            if (!(detail.startsWith("ordered-workers: ") || detail.startsWith("main-core: "))
                    || detail.length() > 240 || !detail.matches("[\\x20-\\x7e]+")) continue;
            Matcher cpu = Pattern.compile("\\bCPU ([0-9]+)\\b").matcher(detail);
            String code = "invalid_worker_cpu_ids";
            if (tunIoCpuId != null && cpu.find()
                    && Integer.toString(tunIoCpuId).equals(cpu.group(1)))
                code = "invalid_tun_io_cpu_id";
            return new NativeStartupFailure(code, detail);
        }
        return null;
    }

    public static final int PINNED_VPP_MAX_WORKERS = 62;
    public static final int VPN_MAX_OWNER_COUNT = PINNED_VPP_MAX_WORKERS - 1;
    public static final WorkerCpuPlacement DEFAULT = new WorkerCpuPlacement(1, 2);
    public final int ownerCount;
    public final int worker0CpuId;
    public final int worker1CpuId;
    private final int[] orderedCpuIds;

    private WorkerCpuPlacement(int worker0, int worker1) {
        this(worker1 < 0 ? new int[] {worker0} : new int[] {worker0, worker1});
    }

    private WorkerCpuPlacement(int[] ordered) {
        orderedCpuIds = ordered.clone();
        ownerCount = ordered.length;
        worker0CpuId = ordered[0];
        worker1CpuId = ordered.length > 1 ? ordered[1] : -1;
    }

    /** Syntax/shape checks only; the native child validates its real CPU sets. */
    public static WorkerCpuPlacement parse(String value) {
        if (value == null || !value.matches("[0-9]{1,10}(,[0-9]{1,10})*"))
            throw new IllegalArgumentException("workerCpuIds requires ordered decimal CPU IDs");
        String[] parts = value.split(",", -1);
        if (parts.length > PINNED_VPP_MAX_WORKERS)
            throw new IllegalArgumentException("workerCpuIds exceeds pinned VPP thread limit");
        int[] ordered = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            long cpu = Long.parseLong(parts[i]);
            if (cpu >= 1024)
                throw new IllegalArgumentException("workerCpuIds exceeds native CPU_SETSIZE");
            if (cpu == 0)
                throw new IllegalArgumentException("workerCpuIds conflicts with main-core 0");
            ordered[i] = (int) cpu;
        }
        return new WorkerCpuPlacement(ordered);
    }

    public String encode() {
        StringBuilder encoded = new StringBuilder();
        for (int i = 0; i < ownerCount; i++) {
            if (i != 0) encoded.append(',');
            encoded.append(orderedCpuIds[i]);
        }
        return encoded.toString();
    }

    public String startupConfig() {
        return "cpu {\n  main-core 0\n  workers " + ownerCount
                + "\n  ordered-workers " + encode() + "\n}\n\n";
    }

    /** Owners may share CPUs, but VPN needs one more worker and a distinct I/O CPU. */
    public int parseTunIoCpuId(String value) {
        if (ownerCount > VPN_MAX_OWNER_COUNT)
            throw new IllegalArgumentException("VPN requires a pinned VPP worker slot for TUN I/O");
        if (value == null || !value.matches("[0-9]{1,10}"))
            throw new IllegalArgumentException("tunIoCpuId requires one decimal CPU ID");
        long parsed = Long.parseLong(value);
        if (parsed == 0 || parsed >= 1024)
            throw new IllegalArgumentException("tunIoCpuId conflicts with main-core or CPU_SETSIZE");
        for (int cpu : orderedCpuIds)
            if (cpu == parsed)
                throw new IllegalArgumentException("tunIoCpuId conflicts with a FlowOwner CPU");
        return (int) parsed;
    }

    public String vpnStartupConfig(String tunIoCpuId) {
        int cpu = parseTunIoCpuId(tunIoCpuId);
        return "cpu {\n  main-core 0\n  workers " + (ownerCount + 1)
                + "\n  ordered-workers " + encode() + "," + cpu + "\n}\n\n";
    }

    public String vpnStartupConfig(int tunIoCpuId) {
        return vpnStartupConfig(Integer.toString(tunIoCpuId));
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof WorkerCpuPlacement)) return false;
        WorkerCpuPlacement value = (WorkerCpuPlacement) other;
        return Arrays.equals(orderedCpuIds, value.orderedCpuIds);
    }

    @Override public int hashCode() {
        return Arrays.hashCode(orderedCpuIds);
    }

    public int cpuId(int owner) {
        return orderedCpuIds[owner];
    }

    boolean containsCpu(int cpu) {
        for (int id : orderedCpuIds) {
            if (id == cpu) return true;
        }
        return false;
    }

    /**
     * Return a new placement with {@code excludedCpu} replaced by {@code replacementCpu}
     * (if non-null and not already present), or removed if at least one owner remains.
     * Returns {@code null} when no valid owner remains.
     */
    WorkerCpuPlacement withoutCpu(int excludedCpu, Integer replacementCpu) {
        if (!containsCpu(excludedCpu)) return this;
        List<Integer> kept = new ArrayList<>(orderedCpuIds.length);
        for (int id : orderedCpuIds) {
            if (id != excludedCpu) kept.add(id);
        }
        if (replacementCpu != null && replacementCpu > 0 && replacementCpu < 1024
                && replacementCpu != excludedCpu && !kept.contains(replacementCpu)) {
            kept.add(replacementCpu);
        }
        if (kept.isEmpty()) return null;
        kept.sort(Integer::compareTo);
        int[] ordered = new int[kept.size()];
        for (int i = 0; i < kept.size(); i++) ordered[i] = kept.get(i);
        return new WorkerCpuPlacement(ordered);
    }

    /**
     * Cross-SoC deterministic startup placement recommendation derived solely
     * from the caller's allowed CPU set and per-CPU capacity/max-frequency.
     * Never mutates DEFAULT; callers may opt into it when no explicit override
     * is configured.
     */
    public static final class Recommendation {
        public final WorkerCpuPlacement owners;
        public final Integer tunIoCpuId;
        public final String topologyClass;

        public Recommendation(WorkerCpuPlacement owners, Integer tunIoCpuId, String topologyClass) {
            this.owners = owners;
            this.tunIoCpuId = tunIoCpuId;
            this.topologyClass = topologyClass;
        }
    }

    /** Parse a Linux cpulist string such as "0-5" or "0-3,6-7" into sorted unique CPU IDs. */
    public static int[] parseCpuList(String text) {
        if (text == null) return new int[0];
        String trimmed = text.trim();
        if (trimmed.isEmpty()) return new int[0];
        boolean[] seen = new boolean[1024];
        int count = 0;
        for (String part : trimmed.split(",", -1)) {
            String token = part.trim();
            if (token.isEmpty()) return new int[0];
            int dash = token.indexOf('-');
            int start;
            int end;
            String startStr;
            String endStr;
            if (dash < 0) {
                startStr = token;
                endStr = token;
            } else {
                if (token.indexOf('-', dash + 1) >= 0) return new int[0];
                startStr = token.substring(0, dash).trim();
                endStr = token.substring(dash + 1).trim();
            }
            if (!startStr.matches("[0-9]{1,4}") || !endStr.matches("[0-9]{1,4}")) return new int[0];
            start = Integer.parseInt(startStr);
            end = Integer.parseInt(endStr);
            if (start < 0 || end < start || end >= 1024) return new int[0];
            for (int cpu = start; cpu <= end; cpu++) {
                if (!seen[cpu]) {
                    seen[cpu] = true;
                    count++;
                }
            }
        }
        int[] out = new int[count];
        int pos = 0;
        for (int cpu = 0; cpu < 1024; cpu++) {
            if (seen[cpu]) out[pos++] = cpu;
        }
        return out;
    }

    /**
     * Recommend an ordered startup placement for the given allowed CPU set and
     * per-CPU capacities (indexed by CPU ID; null or non-positive entries are
     * treated as uniform). Always reserves CPU 0 for main-core 0 and never
     * selects any CPU outside allowedCpus.
     */
    public static Recommendation recommend(int[] allowedCpus, int[] capacities, boolean vpnMode) {
        if (allowedCpus == null || allowedCpus.length == 0) return null;
        boolean[] seen = new boolean[1024];
        List<Integer> pool = new ArrayList<>();
        for (int cpu : allowedCpus) {
            if (cpu <= 0 || cpu >= 1024 || seen[cpu]) continue;
            seen[cpu] = true;
            pool.add(cpu);
        }
        int minRequired = vpnMode ? 2 : 1;
        if (pool.size() < minRequired) return null;

        boolean useCallerCaps = capacities != null;
        if (useCallerCaps) {
            for (int cpu : pool) {
                if (cpu >= capacities.length || capacities[cpu] <= 0) {
                    useCallerCaps = false;
                    break;
                }
            }
        }
        int[] cap = new int[1024];
        int minCap = Integer.MAX_VALUE;
        int maxCap = 0;
        for (int cpu : pool) {
            int c = useCallerCaps ? capacities[cpu] : 1024;
            cap[cpu] = c;
            if (c < minCap) minCap = c;
            if (c > maxCap) maxCap = c;
        }

        Integer tunIo = null;
        if (vpnMode) {
            // Reserve the highest-capacity allowed non-zero CPU (tie-break: highest CPU ID)
            // for the dedicated TUN I/O worker so it does not starve on a LITTLE core.
            int bestIdx = 0;
            for (int i = 1; i < pool.size(); i++) {
                int c = cap[pool.get(i)];
                int bc = cap[pool.get(bestIdx)];
                if (c > bc || (c == bc && pool.get(i) > pool.get(bestIdx))) {
                    bestIdx = i;
                }
            }
            tunIo = pool.remove(bestIdx);
        }

        int maxOwners = vpnMode ? 4 : 2;
        if (pool.size() > maxOwners) {
            // Select the highest-capacity remaining CPUs (tie-break: lower CPU ID).
            pool.sort((a, b) -> {
                int cmp = Integer.compare(cap[b], cap[a]);
                return cmp != 0 ? cmp : Integer.compare(a, b);
            });
            pool = new ArrayList<>(pool.subList(0, maxOwners));
        }
        // Emit selected owner CPUs in deterministic ascending CPU ID order.
        pool.sort(Integer::compareTo);
        int[] ordered = new int[pool.size()];
        for (int i = 0; i < pool.size(); i++) ordered[i] = pool.get(i);

        String cls;
        if (ordered.length <= 1) {
            cls = "single_or_minimal";
        } else if (minCap == maxCap) {
            cls = "uniform";
        } else if ((long) maxCap >= (long) minCap * 2L) {
            cls = "big_little_multi";
        } else {
            cls = "all_big_or_dual_cluster";
        }
        return new Recommendation(new WorkerCpuPlacement(ordered), tunIo, cls);
    }

    private static int readPositiveIntFile(String path) {
        try (BufferedReader reader = new BufferedReader(new FileReader(path))) {
            String line = reader.readLine();
            if (line == null) return 0;
            int value = Integer.parseInt(line.trim());
            return Math.max(value, 0);
        } catch (Exception ignored) {
            return 0;
        }
    }

    /**
     * Pick the highest-capacity allowed non-zero CPU not present in {@code owners}
     * (tie-break: highest CPU ID). Returns {@code null} if no distinct CPU exists.
     */
    static Integer recommendTunIoExcluding(int[] allowedCpus, int[] capacities,
                                           WorkerCpuPlacement owners) {
        if (allowedCpus == null || owners == null) return null;
        boolean useCallerCaps = capacities != null;
        if (useCallerCaps) {
            for (int cpu : allowedCpus) {
                if (cpu <= 0 || cpu >= 1024) continue;
                if (cpu >= capacities.length || capacities[cpu] <= 0) {
                    useCallerCaps = false;
                    break;
                }
            }
        }
        Integer bestCpu = null;
        int bestCap = -1;
        for (int cpu : allowedCpus) {
            if (cpu <= 0 || cpu >= 1024 || owners.containsCpu(cpu)) continue;
            int c = useCallerCaps ? capacities[cpu] : 1024;
            if (bestCpu == null || c > bestCap || (c == bestCap && cpu > bestCpu)) {
                bestCpu = cpu;
                bestCap = c;
            }
        }
        return bestCpu;
    }

    static Integer recommendTunIoExcludingForCurrentProcess(WorkerCpuPlacement owners) {
        int[] allowed = readCurrentProcessAllowedCpus();
        if (allowed.length == 0) return null;
        int[] caps = readCpuCapacities(allowed);
        return recommendTunIoExcluding(allowed, caps, owners);
    }

    static boolean isCpuAllowed(int cpu, int[] allowedCpus) {
        if (allowedCpus == null || allowedCpus.length == 0) return true;
        for (int allowed : allowedCpus) {
            if (allowed == cpu) return true;
        }
        return false;
    }

    boolean allCpusAllowed(int[] allowedCpus) {
        if (allowedCpus == null || allowedCpus.length == 0) return true;
        for (int cpu : orderedCpuIds) {
            if (!isCpuAllowed(cpu, allowedCpus)) return false;
        }
        return true;
    }

    static int[] readCurrentProcessAllowedCpus() {
        String allowedList = null;
        try (BufferedReader reader = new BufferedReader(new FileReader("/proc/self/status"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith("Cpus_allowed_list:")) {
                    allowedList = line.substring("Cpus_allowed_list:".length()).trim();
                    break;
                }
            }
        } catch (Exception ignored) {
            return new int[0];
        }
        return parseCpuList(allowedList);
    }

    private static int[] readCpuCapacities(int[] allowed) {
        int maxCpu = allowed[allowed.length - 1];
        int[] caps = new int[maxCpu + 1];
        boolean allHaveCap = true;
        for (int cpu : allowed) {
            int c = readPositiveIntFile("/sys/devices/system/cpu/cpu" + cpu + "/cpu_capacity");
            if (c <= 0) allHaveCap = false;
            caps[cpu] = c;
        }
        if (!allHaveCap) {
            boolean allHaveFreq = true;
            for (int cpu : allowed) {
                int f = readPositiveIntFile(
                        "/sys/devices/system/cpu/cpu" + cpu + "/cpufreq/cpuinfo_max_freq");
                if (f <= 0) allHaveFreq = false;
                caps[cpu] = f;
            }
            if (!allHaveFreq) caps = null;
        }
        return caps;
    }

    /** Probe /proc/self/status Cpus_allowed_list and sysfs cpu_capacity/max_freq. */
    public static Recommendation recommendForCurrentProcess(boolean vpnMode) {
        int[] allowed = readCurrentProcessAllowedCpus();
        if (allowed.length == 0) return null;
        int[] caps = readCpuCapacities(allowed);
        return recommend(allowed, caps, vpnMode);
    }
}
