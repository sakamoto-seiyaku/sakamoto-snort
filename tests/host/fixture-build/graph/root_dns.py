"""Generate the projection and VPP include seam shared by the two DNS adapters."""
from pathlib import Path
import re
import sys
from common import ROOT, write

GRAPH = (ROOT / 'src/product/vpp/product_packet_graph.c').read_text()


def function(name, result):
    match = re.search(r'\n' + name + r'\s*\([^;]*?\n\{', GRAPH, re.S)
    assert match, name
    depth = 0
    for token in re.finditer(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|[{}]', GRAPH[match.end()-1:], re.S):
        if token.group() == '{':
            depth += 1
        elif token.group() == '}':
            depth -= 1
            if not depth:
                return result + '\n' + GRAPH[match.start()+1:match.end()-1+token.end()] + '\n'
    raise AssertionError(name)


directory = Path(sys.argv[1])
write(directory / 'vlib/vlib.h', '/* Controlled VPP buffer dependency. */\n')
write(directory / 'vlib/file.h', '/* Controlled VPP file dependency. */\n')
write(directory / 'root_dns_projection.inc',
    '\n#include "core/graph/product_dns_context.h"\n#include "bridge/product_dns_bridge.h"\n'
    '#define product_root_dns_vpn_authorized product_dns_bridge_vpn_authorized\n'
    '#define product_root_dns_vpn_return_admit product_dns_bridge_vpn_return_admit\n'
    '#define product_root_dns_vpn_reply_complete product_dns_bridge_vpn_reply_complete\n'
    '#define product_root_dns_vpn_reply_freed product_dns_bridge_vpn_reply_freed\n'
    '#define product_root_dns_vpn_tcp_query product_dns_bridge_vpn_tcp_query\n'
    '#define product_root_dns_vpn_tcp_done product_dns_bridge_vpn_tcp_done\n'
    '#define product_root_dns_adapter_pending product_dns_bridge_pending\n'
    + function('product_packet_graph_dns_identity', 'static product_dns_identity_t')
    + function('product_packet_graph_dns_response_prepare', 'static void'))
