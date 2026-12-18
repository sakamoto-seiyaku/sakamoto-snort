#!/usr/bin/env python3
"""Execute the Product DNS graph boundary with controlled VPP buffer storage.

The inspector is a dependency seam; shared message/policy behavior is covered by
product_dns_query_test.c. This exercises the actual graph eligibility, original
wire bounds, context projection and snapshot fact handoff for both Adapters.
"""
import subprocess
import sys

sys.dont_write_bytecode = True
from fixtures.graph.prebuilt import executable

subprocess.run([executable("sakamoto-fixture-dns-graph")], check=True, timeout=10)
