"""Use the configured VAPI compiler for both CMake compile and link rules."""
import os
import sys

driver, default_driver, *flags = sys.argv[1:]
os.execv(driver, [driver, *flags])
