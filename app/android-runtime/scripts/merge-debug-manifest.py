#!/usr/bin/env python3
"""Apply the runtime's application-only debug manifest overlay for aapt2."""
import sys
import xml.etree.ElementTree as ET


main_path, overlay_path, output_path = sys.argv[1:]
ET.register_namespace("android", "http://schemas.android.com/apk/res/android")
main = ET.parse(main_path)
overlay = ET.parse(overlay_path).getroot()
if overlay.get("package") != main.getroot().get("package") or [
    element.tag for element in overlay
] != ["application"]:
    raise SystemExit("Debug overlay must target the main package and contain one application")
application = main.getroot().find("application")
application.attrib.update(overlay[0].attrib)
application.extend(overlay[0])
main.write(output_path, encoding="utf-8", xml_declaration=True)
