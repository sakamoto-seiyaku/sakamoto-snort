#!/usr/bin/env python3
"""Exercise packaged profiles and the real startup.conf writer on the host JVM."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE_SETS = ROOT / 'app/android-runtime/src'
MAIN_JAVA = SOURCE_SETS / 'main/java'
DEBUG_JAVA = SOURCE_SETS / 'debug/java'
PACKAGE = MAIN_JAVA / 'com/sakamoto/snort/androidruntime'
SOURCES = [PACKAGE / (name + '.java') for name in (
    'VpnPacketProfile', 'VppProcessSupervisor', 'RuntimeProfile', 'ProductCoreOwner',
    'WorkerCpuPlacement')]
ANDROID_JAR = os.environ.get(
    'SAKAMOTO_ANDROID_ANDROID_JAR', '/home/js/android/lineage/prebuilts/sdk/36/public/android.jar')
TEST = r'''
package com.sakamoto.snort.androidruntime;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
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
  static String startupBuffers(File base, RuntimeProfile mode, VpnPacketProfile packet, int count)
      throws IOException {
    File dir=Files.createTempDirectory(base.toPath(), mode.wireName).toFile();
    String runtime=new File(dir, "runtime").getAbsolutePath();
    ProductCoreOwner.OwnerRecord owner=ProductCoreOwner.OwnerRecord.create(
        1, "00000000-0000-0000-0000-000000000001", mode, runtime,
        runtime+"/api.sock", "host", "v26.10");
    VppProcessSupervisor.prepareProductCoreProfile(dir, base, owner, WorkerCpuPlacement.DEFAULT,
        mode==RuntimeProfile.VPN ? 3 : null, packet, count, false, null, 0);
    String config=Files.readString(new File(dir, "startup.conf").toPath());
    int start=config.indexOf("buffers {");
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
    for (VpnPacketProfile packet:new VpnPacketProfile[]{original,previous,large,control}) {
      for (int count:new int[]{0,512,4096})
        assert startupBuffers(base, RuntimeProfile.VPN, packet, count).equals(packet.bufferConfig(count));
      assert startupBuffers(base, RuntimeProfile.ROOT, packet, 0).equals(
          "buffers {\n  virtual-only\n  buffers-per-numa 8192\n  default data-size 2048\n}\n");
    }
    assert startupBuffers(base, RuntimeProfile.ROOT, large, 8192).equals(
        "buffers {\n  page-size default\n  buffers-per-numa 8192\n  default data-size 2048\n}\n");
    for (int count:new int[]{-1,512,4096,8191,8193}) {
      try {
        startupBuffers(base, RuntimeProfile.ROOT, original, count);
        throw new AssertionError("Root capacity accepted: "+count);
      } catch(IOException expected) {
        assert expected.getMessage().contains("Root buffer validation");
      }
    }
    System.out.println("VPN MTU/profile/storage/capacity agreement PASS");
  }
}
'''
with tempfile.TemporaryDirectory(prefix='vpn-packet-profile-') as folder:
    tmp = Path(folder)
    harness = tmp / 'ProfileTest.java'
    harness.write_text(TEST)
    # Resolve the Debug constant without emitting Android service classes.
    subprocess.run(['javac', '-implicit:none', '-classpath', ANDROID_JAR,
                    '-sourcepath', os.pathsep.join(map(str, (MAIN_JAVA, DEBUG_JAVA))),
                    '-d', str(tmp), *map(str, SOURCES), str(harness)], check=True)
    subprocess.run(['java', '-ea', '-cp', str(tmp),
                    'com.sakamoto.snort.androidruntime.ProfileTest', str(tmp)], check=True)
