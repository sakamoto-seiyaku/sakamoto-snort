#!/usr/bin/env python3
"""Exercise packaged profiles and the real startup.conf writer on the host JVM."""
import os
from pathlib import Path
import subprocess
import tempfile
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[2]
TOOLCHAIN = ROOT / 'tools/product/toolchain-env.sh'
SOURCE_SETS = ROOT / 'app/android-runtime/src'
MAIN_JAVA = SOURCE_SETS / 'main/java'
DEBUG_JAVA = SOURCE_SETS / 'debug/java'
PACKAGE = MAIN_JAVA / 'com/sakamoto/snort/androidruntime'
SOURCES = [PACKAGE / (name + '.java') for name in (
    'VpnPacketProfile', 'VppProcessSupervisor', 'RuntimeProfile', 'ProductCoreOwner',
    'WorkerCpuPlacement', 'WorkerPlacementPreferences', 'VpnSocketBroker', 'UnderlayNetworkTracker')]
BROKER_TESTS = ('VpnSocketBrokerShutdownTest', 'VpnSocketBrokerOrderingTest')
SOURCES.extend(ROOT / 'tests/android' / (name + '.java') for name in BROKER_TESTS)
TEST = r'''
package com.sakamoto.snort.androidruntime;
import android.content.SharedPreferences;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
public final class ProfileTest {
  static Properties profile(String large,String mtu,String mss,String buffer,String virtual) {
    Properties p=new Properties();
    p.setProperty("vpnLargeSegmentExperiment",large); p.setProperty("vpnTunMtu",mtu);
    p.setProperty("vpnTcpMss",mss); p.setProperty("vpnBufferDataBytes",buffer);
    p.setProperty("vpnBufferVirtualOnly",virtual); return p;
  }
  static void reject(Properties p) throws Exception {
    try { VpnPacketProfile.fromManifest(p); throw new AssertionError("profile accepted: "+p); }
    catch(IOException expected) { }
  }
  static void placementRestart(File base) throws Exception {
    Map<String,String> saved=new HashMap<>();
    ClassLoader loader=ProfileTest.class.getClassLoader();
    Object editor=Proxy.newProxyInstance(loader,new Class[]{SharedPreferences.Editor.class},
        (proxy,method,args)->{
          switch(method.getName()) {
            case "putString": saved.put((String)args[0],(String)args[1]); return proxy;
            case "commit": return true;
            default: throw new AssertionError(method);
          }
        });
    SharedPreferences prefs=(SharedPreferences)Proxy.newProxyInstance(loader,
        new Class[]{SharedPreferences.class},(proxy,method,args)->{
          switch(method.getName()) {
            case "edit": return editor;
            case "getString": return saved.getOrDefault(args[0],(String)args[1]);
            default: throw new AssertionError(method);
          }
        });
    WorkerPlacementPreferences choices=new WorkerPlacementPreferences(prefs,
        vpn -> WorkerCpuPlacement.recommend(new int[]{0,1,2,3,4,5},
            new int[]{150,150,150,150,512,512}, vpn),
        null, () -> new int[]{0,1,2,3,4,5});
    assert choices.savedWorkers().encode().equals("4,5");
    WorkerPlacementPreferences.Selection freshVpn=choices.select(
        RuntimeProfile.VPN,null,null,false,null,null,null);
    assert freshVpn.workers.encode().equals("1,2,3,4") && freshVpn.tunIoCpuId==5;
    WorkerPlacementPreferences twoCore=new WorkerPlacementPreferences(prefs,
        vpn -> WorkerCpuPlacement.recommend(new int[]{0,1}, null, vpn),
        null, () -> new int[]{0,1});
    try {
      twoCore.select(RuntimeProfile.VPN,null,null,false,null,null,null);
      throw new AssertionError("insufficient cores accepted for VPN");
    } catch(WorkerPlacementPreferences.InvalidPlacement error) {
      assert error.code.equals("invalid_tun_io_cpu_id");
    }
    try {
      choices.select(RuntimeProfile.VPN,"1,2","0",false,null,null,null);
      throw new AssertionError("invalid explicit TUN CPU accepted");
    } catch(WorkerPlacementPreferences.InvalidPlacement error) {
      assert error.code.equals("invalid_tun_io_cpu_id");
    }
    for(String arm:new String[]{"1,2,3:4","1,2,3:5","1,2,3,4:5"}) {
      String[] parts=arm.split(":");
      WorkerPlacementPreferences.Selection selection=choices.select(
          RuntimeProfile.VPN,parts[0],parts[1],false,null,null,null);
      assert choices.persist(RuntimeProfile.VPN,selection.workers,selection.tunIoCpuId);
      assert choices.persist(RuntimeProfile.ROOT,selection.workers,null);
      choices=new WorkerPlacementPreferences(prefs, null, null, () -> new int[]{0,1,2,3,4,5});
      WorkerPlacementPreferences.Selection restart=choices.select(
          RuntimeProfile.VPN,null,null,false,null,null,null);
      assert restart.workers.encode().equals(parts[0]);
      assert restart.tunIoCpuId.toString().equals(parts[1]);
      assert choices.select(RuntimeProfile.ROOT,null,null,false,null,null,null).tunIoCpuId==null;
      try {
        choices.select(RuntimeProfile.VPN,null,"6",true,RuntimeProfile.VPN,
            restart.workers,restart.tunIoCpuId);
        throw new AssertionError("changed live IO CPU");
      } catch(WorkerPlacementPreferences.InvalidPlacement error) {
        assert error.code.equals("worker_placement_requires_restart");
      }
      File dir=Files.createTempDirectory(base.toPath(),"placement").toFile();
      String runtime=new File(dir,"runtime").getAbsolutePath();
      ProductCoreOwner.OwnerRecord owner=ProductCoreOwner.OwnerRecord.create(
          1,"00000000-0000-0000-0000-000000000001",RuntimeProfile.VPN,runtime,
          runtime+"/api.sock","host","v26.10");
      VppProcessSupervisor.prepareProductCoreProfile(dir,base,owner,restart.workers,
          restart.tunIoCpuId,VpnPacketProfile.standard(),0,false,null,0);
      String config=Files.readString(new File(dir,"startup.conf").toPath());
      assert config.contains("ordered-workers "+parts[0]+","+parts[1]+"\n");
      assert config.endsWith("product-flow-runtime { entries 8192 }\n");
    }
  }
  static void startupEnvironment() throws Exception {
    Map<String,String> env=new HashMap<>();
    String key="SAKAMOTO_PRODUCT_VPN_HEV_LIMITS";
    for(String limits:new String[]{"1,3,1,1,1","256,258,256,1024,8192"}) {
      VppProcessSupervisor.configureVpnStartup(env,5,true,true,limits);
      assert limits.equals(env.get(key));
      assert "5".equals(env.get("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID"));
      assert "1".equals(env.get("SAKAMOTO_PRODUCT_VPN_BROKER_TIMING"));
    }
    VppProcessSupervisor.configureVpnStartup(env,4,false,false,"1,3,1,1,1");
    assert !env.containsKey(key) && "0".equals(env.get("SAKAMOTO_PRODUCT_VPN_BROKER_TIMING"));
    for(String limits:new String[]{"1,2,1,1,1","0,3,1,1,1","257,3,1,1,1","1,259,1,1,1",
        "1,3,257,1,1","1,3,1,1025,1","1,3,1,1,8193","1,3,1,1","1,3,1,1,1,1"}) {
      try {
        VppProcessSupervisor.configureVpnStartup(env,5,false,true,limits);
        throw new AssertionError("invalid limits "+limits);
      } catch(IOException expected) { assert !env.containsKey(key); }
    }
  }
  static String startupPools(File base, RuntimeProfile mode, VpnPacketProfile packet, int count,
                             boolean hevValidation, int flowEntries) throws IOException {
    File dir=Files.createTempDirectory(base.toPath(), mode.wireName).toFile();
    String runtime=new File(dir, "runtime").getAbsolutePath();
    ProductCoreOwner.OwnerRecord owner=ProductCoreOwner.OwnerRecord.create(
        1, "00000000-0000-0000-0000-000000000001", mode, runtime,
        runtime+"/api.sock", "host", "v26.10");
    VppProcessSupervisor.prepareProductCoreProfile(dir, base, owner, WorkerCpuPlacement.DEFAULT,
        mode==RuntimeProfile.VPN ? 3 : null, packet, count, hevValidation, null, flowEntries);
    String config=Files.readString(new File(dir, "startup.conf").toPath());
    int start=config.indexOf("buffers {");
    int flow=config.indexOf("product-flow-runtime");
    if(flow>=0 && (start<0 || flow<start)) start=flow;
    return start<0 ? "" : config.substring(start);
  }
  public static void main(String[] args) throws Exception {
    VpnPacketProfile original=VpnPacketProfile.fromManifest(new Properties());
    assert original.mtu==1500 && original.bufferConfig(0).isEmpty();
    assert original.bufferConfig(512).equals("buffers { buffers-per-numa 512 }\n");
    VpnPacketProfile previous=VpnPacketProfile.fromManifest(profile("ON","3000","2940","3072","OFF"));
    assert previous.mtu==3000 && !previous.virtualOnly;
    VpnPacketProfile large=VpnPacketProfile.fromManifest(profile("ON","10000","9940","10240","ON"));
    assert large.mtu==10000 && large.virtualOnly;
    assert large.bufferConfig(0).equals("buffers { virtual-only buffers-per-numa 2048 default data-size 10240 }\n");
    assert large.bufferConfig(512).contains("buffers-per-numa 512 ");
    VpnPacketProfile control=VpnPacketProfile.fromManifest(profile("ON","3000","2940","10240","ON"));
    assert control.bufferConfig(0).equals(large.bufferConfig(0));
    reject(profile("ON","10000","9940","3072","OFF"));
    reject(profile("ON","10000","9940","10240","OFF"));
    reject(profile("ON","10000","2940","10240","ON"));
    reject(profile("OFF","10000","9940","10240","ON"));
    reject(profile("ON","1500","1360","2048","OFF"));
    reject(profile("ON","10000","9940","10240","yes"));
    reject(profile("ON","10000","9940","10000","ON"));
    reject(profile("ON","8500","8440","10240","ON"));
    reject(profile("ON","n/a","9940","10240","ON"));
    for(int count:new int[]{1,511,513,4097}) {
      try { large.bufferConfig(count); throw new AssertionError("capacity accepted"); }
      catch(IOException expected) { }
    }
    assert !VpnPacketProfile.supportsMtu(9999) && !VpnPacketProfile.supportsMtu(0);
    File base=new File(args[0]).getAbsoluteFile();
    placementRestart(base);
    startupEnvironment();
    String vpnFlows="product-flow-runtime { entries 8192 }\n";
    for (VpnPacketProfile packet:new VpnPacketProfile[]{original,previous,large,control}) {
      for (int count:new int[]{0,512,4096})
        assert startupPools(base, RuntimeProfile.VPN, packet, count, false, 0)
            .equals(packet.bufferConfig(count)+vpnFlows);
      assert startupPools(base, RuntimeProfile.ROOT, packet, 0, false, 0).equals(
          "buffers {\n  virtual-only\n  buffers-per-numa 8192\n  default data-size 2048\n}\n");
    }
    assert startupPools(base, RuntimeProfile.VPN, original, 0, false, 1).equals(vpnFlows);
    assert startupPools(base, RuntimeProfile.VPN, original, 0, true, 0).equals(vpnFlows);
    for (int entries:new int[]{1,1024})
      assert startupPools(base, RuntimeProfile.VPN, large, 512, true, entries)
          .equals(large.bufferConfig(512)+"product-flow-runtime { entries "+entries+" }\n");
    for (int entries:new int[]{-1,1025,8192}) {
      try {
        startupPools(base, RuntimeProfile.VPN, original, 0, true, entries);
        throw new AssertionError("HEV validation capacity accepted: "+entries);
      } catch(IOException expected) {
        assert expected.getMessage().contains("FlowRuntime validation capacity");
      }
    }
    assert startupPools(base, RuntimeProfile.ROOT, large, 8192, false, 0).equals(
        "buffers {\n  page-size default\n  buffers-per-numa 8192\n  default data-size 2048\n}\n");
    for (int count:new int[]{-1,512,4096,8191,8193}) {
      try {
        startupPools(base, RuntimeProfile.ROOT, original, count, false, 0);
        throw new AssertionError("Root capacity accepted: "+count);
      } catch(IOException expected) {
        assert expected.getMessage().contains("Root buffer validation");
      }
    }
    System.out.println("VPN MTU/profile/storage/capacity agreement PASS");
  }
}
'''


def resolve_android_java():
    result = subprocess.run(['bash', str(TOOLCHAIN), '--print-android-java'],
                            text=True, capture_output=True)
    if result.returncode:
        raise SystemExit(f'Android Java environment error: {result.stderr.strip()}')
    tools = dict(line.split('=', 1) for line in result.stdout.splitlines())
    jar = tools['ANDROID_JAR']
    try:
        with ZipFile(jar) as platform:
            platform.getinfo('android/content/Intent.class')
    except (OSError, BadZipFile, KeyError) as error:
        raise SystemExit(f'Android Java environment error: invalid android.jar {jar}: {error}')
    return tools


tools = resolve_android_java()
with tempfile.TemporaryDirectory(prefix='vpn-packet-profile-') as folder:
    tmp = Path(folder)
    harness = tmp / 'ProfileTest.java'
    harness.write_text(TEST)
    # Capacity overrides exercise Debug. javac resolves the real variant's
    # constant but emits only the profile and harness for the host JVM.
    subprocess.run([tools['JAVAC'], '-implicit:none', '-classpath', tools['ANDROID_JAR'],
                    '-sourcepath', os.pathsep.join(map(str, (MAIN_JAVA, DEBUG_JAVA))),
                    '-d', str(tmp), *map(str, SOURCES), str(harness)], check=True)
    classpath = os.pathsep.join((str(tmp), tools['ANDROID_JAR']))
    subprocess.run([tools['JAVA'], '-ea', '-cp', classpath,
                    'com.sakamoto.snort.androidruntime.ProfileTest', str(tmp)], check=True)
    for name in BROKER_TESTS:
        subprocess.run([tools['JAVA'], '-ea', '-cp', classpath,
                        'com.sakamoto.snort.androidruntime.' + name], check=True, timeout=30)
