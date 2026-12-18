#!/usr/bin/env python3
"""Execute Product external batch submission and both single-item implementations."""
import sys

sys.dont_write_bytecode = True
from fixtures.batch.prebuilt import TUN, run

run("external-batch-00", timeout=5, environment=TUN, source_variable="SAKAMOTO_TEST_VPP_BUFFER_FUNCS")
run("external-batch-01", timeout=5, environment=TUN, source_variable="SAKAMOTO_TEST_VPP_BUFFER_FUNCS")
run("external-batch-10", timeout=5, environment=TUN, source_variable="SAKAMOTO_TEST_VPP_BUFFER_FUNCS")
run("external-batch-11", timeout=5, environment=TUN, source_variable="SAKAMOTO_TEST_VPP_BUFFER_FUNCS")
