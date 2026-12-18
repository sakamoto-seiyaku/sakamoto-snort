#!/usr/bin/env python3
"""Test-only ordered logical evaluator; never reads compiled rules/indexes.

Logical AST + packet facts produce expectations. The separate encoder supplies
source bytes to the real compiler, and only the public match result is compared.
"""
from collections import namedtuple
from concurrent.futures import ProcessPoolExecutor, as_completed
import ctypes as C
from functools import lru_cache
import ipaddress
import multiprocessing
import os
from pathlib import Path
import random

ROOT = Path(__file__).resolve().parents[2]
U8, U16, U32, U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64

class Rule(C.Structure):
    _fields_ = [('expression_length', U32), ('expression', U8*64), ('rule_id', U64), ('name', U8*64)] + [
        (n, U32) for n in ('uid', 'network_context_id', 'ifindex', 'priority', 'order', 'reason_id')] + [
        (n, U16) for n in ('source_port_first', 'source_port_last', 'destination_port_first', 'destination_port_last')] + [
        (n, U8) for n in ('family', 'protocol', 'direction', 'source_prefix_length', 'destination_prefix_length', 'action', 'mode')] + [
        ('source_address', U8*16), ('destination_address', U8*16)]

class Packet(C.Structure):
    _fields_ = [(n, U32) for n in ('uid', 'network_context_id', 'ifindex')] + [
        (n, U16) for n in ('source_port', 'destination_port')] + [(n, U8) for n in (
        'family', 'protocol', 'direction', 'uid_known', 'direction_known', 'network_context_known', 'ifindex_known', 'ports_available')] + [
        ('source_address', U8*16), ('destination_address', U8*16)] + [(n, U8) for n in ('ct_state', 'flow_direction', 'ct_state_known', 'flow_direction_known')] + [('protocol_set', U64), ('protocol_set_known', U8), ('sni_result', U8), ('domain_lists', U64), ('domain_source', U8), ('domain_available', U8)]

class DomainEntry(C.Structure):
    _fields_ = [('list',U32),('mode',U32),('length',U32),('name',U8*256)]
class DomainSource(C.Structure):
    _fields_ = [('list_count',U32),('entry_count',U32),('entries',DomainEntry*256)]

DOMAIN_LISTS = {
    0: [('exact','example.com')],
    1: [('descendants','example.com')],
    2: [('descendants','com')],
    3: [('exact','xn--bcher-kva.example')],
    4: [('descendants','foo.example.com')],
    63: [('exact','other.test')],
}
DOMAIN_BACKEND = None

class Result(C.Structure):
    _fields_ = [(n, U8) for n in ('evaluation', 'stage_verdict', 'action', 'no_match_reason', 'mode', 'actual_action')] + [
        ('rule_id', U64)] + [(n, U32) for n in ('reason_id', 'priority', 'order', 'winner_rank', 'rule_index', 'probes', 'probe_limit', 'subject_probes', 'candidate_count', 'subtable_probes', 'key_probes', 'skimg2_scope_id')] + [
        (n, U8) for n in ('skimg2_deferred_to_post', 'skimg2_pre_final', 'skimg2_default_drop', 'skimg2_matched_rule')] + [
        ('skimg2_shadow_count', U32)]

class CacheIdentity(C.Structure):
    _fields_ = [(n, U64) for n in ("generation", "revision", "snapshot_hash", "flow_incarnation")]

class Budget(C.Structure):
    _fields_ = [(n, U32) for n in ('direct_entries', 'index_entries', 'factor_rules', 'condition_items', 'peak_bytes')]

class Plan(C.Structure):
    _fields_ = [(n, U32) for n in ('direct_rules', 'factorized_rules', 'residual_rules', 'condition_items',
                                  'query_state_bytes', 'compile_scratch_bytes', 'publication_peak_bytes')]

# Only immutable address values are shared between scenarios.
_address = lru_cache(maxsize=256)(ipaddress.ip_address)

@lru_cache(maxsize=256)
def _network(prefix):
    return ipaddress.ip_network(prefix, strict=False)

# No production opcodes, compiled entries, indexes, masks or caches here.
def logical_truth(expr, facts):
    op, *args = expr
    if op == 'not':
        truth = logical_truth(args[0], facts)
        return None if truth is None else not truth
    if op in ('and', 'or'):
        truths = [logical_truth(arg, facts) for arg in args]
        if op == 'and':
            if False in truths: return False
            return None if None in truths else True
        if True in truths: return True
        return None if None in truths else False
    if op == 'no_sni':
        return None if facts.get('sni') is None else facts['sni'] == 'absent'
    if op == 'domain':
        if facts.get('sni') is None: return None
        if facts['sni'] == 'absent': return False
        labels = facts.get('name','example.com').lower().split('.')
        for mode, domain in facts.get("domain_source", DOMAIN_LISTS).get(args[0], []):
            wanted = domain.split('.')
            if labels == wanted or (mode == 'descendants' and len(labels) > len(wanted) and labels[-len(wanted):] == wanted):
                return True
        return False
    fact = facts[op]
    if fact is None: return None
    if op == 'lpi': return args[0] in fact
    if op in ('src', 'dst'):
        return _address(fact) in _network(args[0])
    if op in ('sport', 'dport'):
        return args[0] <= fact <= args[1]
    return fact == args[0]

def domain_memberships(facts):
    if facts.get('sni') != 'name': return 0
    return sum(1 << number for number in facts.get('domain_source', DOMAIN_LISTS)
               if logical_truth(('domain',number), facts))

def contains_sni(expr):
    return expr[0] in ('no_sni','domain') or (expr[0] in ('and','or','not') and any(contains_sni(e) for e in expr[1:]))

def ordered_reference(rules, facts):
    effective = sorted((r for r in rules if facts['uid'] == r['uid']),
                       key=lambda r: (r['priority'], r['order'], r['id']))
    for rank, rule in enumerate(effective, start=1):
        if contains_sni(rule['expr']) and not ({1003,1004,1020} & (facts.get('lpi') or set())):
            continue
        if logical_truth(rule['expr'], facts) is True:
            return dict(rule_id=rule['id'], winner_rank=rank, action=rule['action'],
                        mode=rule['mode'], actual_action=1 if rule['mode'] else rule['action'],
                        reason_id=rule['reason'], priority=rule['priority'], order=rule['order'])
    # The matcher returns NoMatch/NONE; graph completion supplies default ALLOW.
    return dict(rule_id=0, action=0, actual_action=0, mode=0, reason_id=0, priority=0, order=0, winner_rank=0)

# This request adapter does not participate in reference evaluation.
def encode(expr):
    op, *args = expr
    if op in ('and', 'or', 'not'):
        return b''.join(encode(arg) for arg in args) + bytes([{'and':1, 'or':2, 'not':3}[op]])
    if op == 'no_sni': return bytes([16,1])
    if op == 'domain': return bytes([17,args[0]])
    if op == 'lpi': return bytes([15])+args[0].to_bytes(4, 'little')
    if op in ('ct', 'flowdir'):
        return bytes([13 if op == 'ct' else 14, args[0]])
    if op in ('family', 'protocol', 'direction'):
        return bytes([{'family':4, 'protocol':5, 'direction':6}[op], args[0]])
    if op in ('network', 'interface'):
        return bytes([7 if op == 'network' else 8])+args[0].to_bytes(4, 'little')
    if op in ('sport', 'dport'):
        return bytes([11 if op == 'sport' else 12])+b''.join(n.to_bytes(2, 'little') for n in args)
    net = _network(args[0])
    return bytes([9 if op == 'src' else 10, net.version, net.prefixlen])+net.network_address.packed.ljust(16, b'\0')

def packet(facts):
    p = Packet(uid=facts['uid'] or 0, uid_known=facts['uid'] is not None,
               family=facts['family'], protocol=facts['protocol'])
    for key, field in [('direction','direction'), ('network','network_context'), ('interface','ifindex')]:
        setattr(p, field+'_known', facts[key] is not None)
        setattr(p, 'network_context_id' if key == 'network' else field, facts[key] or 0)
    p.ports_available = facts['sport'] is not None and facts['dport'] is not None
    p.source_port, p.destination_port = facts['sport'] or 0, facts['dport'] or 0
    p.source_address[:] = _address(facts['src']).packed.ljust(16, b'\0')
    p.destination_address[:] = _address(facts['dst']).packed.ljust(16, b'\0')
    p.ct_state, p.flow_direction = facts.get("ct") or 0, facts.get("flowdir") or 0
    p.ct_state_known, p.flow_direction_known = facts.get("ct") is not None, facts.get("flowdir") is not None
    p.protocol_set_known = facts.get("lpi") is not None
    p.protocol_set = sum(1 << (value-1001) for value in (facts.get("lpi") or set()))
    p.sni_result = {None:0,"name":1,"absent":2}[facts.get("sni")]
    if p.sni_result == 1 and DOMAIN_BACKEND:
        p.domain_lists = DOMAIN_BACKEND(facts.get('name','example.com'))
    return p

def source(rule):
    encoded = encode(rule['expr'])
    r = Rule(expression_length=len(encoded), rule_id=rule['id'], uid=rule['uid'],
             network_context_id=2**32-1, ifindex=2**32-1, priority=rule['priority'], order=rule['order'],
             reason_id=rule['reason'], source_port_last=65535, destination_port_last=65535,
             action=rule['action'], mode=rule['mode'])
    r.expression[:len(encoded)] = encoded
    return r

def logical(expr, identity=10, priority=1, order=0, action=2, mode=0, uid=17):
    return dict(expr=expr, id=identity, priority=priority, order=order, action=action, mode=mode, uid=uid, reason=identity+100)

BASE = dict(uid=17, family=4, protocol=17, direction=3, network=1, interface=9,
            src='192.0.2.1', dst='198.51.100.255', sport=0, dport=65535, ct=None, flowdir=None, lpi=None)

SCENARIO_COUNT = 18_490
SHARD_COUNT = 30
PLANS = ('direct', 'factorized', 'residual')
Scenario = namedtuple('Scenario', 'rules facts hand_winner positions', defaults=(None, None))


def collision_rules():
    return [logical(('dport', p, p), identity=1000+p, priority=p%3, order=127-p)
            for p in range(128)]


def scenarios():
    """Generate once in serial order; yielded cases must not be mutated later."""
    def placed(rules, facts, pre_id, post_id):
        return Scenario(rules, facts, positions=(pre_id, post_id))

    # R1: each published identity includes NOT and full-set cache transitions.
    for target in tuple(range(1001,1021)):
        # T12: set membership, NOT, availability and full application dependencies.
        for published in (None, set(), {1002}, {1003}, {1006}, {1007}, {1008}, {1009}, {1010}, {1011}, {1012}, {1013}, {1014}, {1015}, {1016}, {1017}, {1018}, {1019}, {1020}, {1016,1017,1018,1019,1020}, {1011,1012,1013,1014,1015}, {1003,1008,1010}, {1003,1008,1010,1014}, {1004,1006}, {1002,1003}, set(range(1001,1021))):
            for mode in (0,1):
                for ranges in ((1,6),(1,65534)):
                    expr=('and',('and',('sport',*ranges),('dport',*ranges)),('lpi',target))
                    rules=[logical(expr,identity=10,priority=1,mode=mode),
                           logical(('not',('lpi',target)),identity=20,priority=2),
                           logical(('lpi',1002),identity=30,priority=3,action=1),
                           logical(('family',4),identity=40,priority=4,action=1)]
                    for port in (0,1,6,7,65534,65535):
                        yield Scenario(rules, BASE | dict(lpi=published,sport=port,dport=port))
            for expr, truth in [(('lpi',target), None if published is None else target in published),
                                (('not',('lpi',target)), None if published is None else target not in published)]:
                yield Scenario([logical(expr)], BASE | dict(lpi=published),10 if truth is True else 0)

    # T10: 16 / 32 / 900 exact-mask products and every range edge, with
    # same-action competitors, observe mode and dynamic whole-rule placement.
    # Expected truth is inclusive arithmetic in the independent logical AST.
    for source_range, destination_range in [((1,6),(1,6)), ((1,6),(1,30)),
                                             ((1,65534),(1,65534)), ((0,65535),(0,65535))]:
        intervals = ('and', ('sport',*source_range), ('dport',*destination_range))
        for mode in (0,1):
            rules = [logical(('and', intervals, ('ct',2)), identity=30, priority=1, mode=mode),
                     logical(intervals, identity=20, priority=1, order=1, mode=mode),
                     logical(('or',('network',7),('not',('interface',9))),identity=10,priority=2),
                     logical(('family',4),identity=40,priority=3,action=1)]
            for sport in (0,1,3,6,7,30,31,65534,65535,None):
                for dport in (0,1,6,7,30,31,65534,65535,None):
                    for ct in (None,1,2):
                        yield Scenario(list(reversed(rules)), BASE | dict(sport=sport,dport=dport,ct=ct,
                            network=None,interface=9))

    # T09: equal masks across priority, same action/different winners, residual
    # failure and equal-priority order/id bounds despite reverse table layout.
    for reverse in (False, True):
        rules = [logical(('and', ('dport',100,199), ('network',7)), identity=30, priority=1, order=0),
                 logical(('and', ('dport',100,199), ('ct',2)), identity=20, priority=1, order=1),
                 logical(('dport',100,199), identity=10, priority=1, order=1),
                 logical(('dport',0,65535), identity=40, priority=2, action=1)]
        if reverse: rules.reverse()
        for port in (0, 99, 100, 127, 128, 150, 199, 200, 255, 65535):
            for network in (None, 1, 7):
                for ct in (None,1,2):
                    yield Scenario(rules, BASE | dict(dport=port, network=network, ct=ct))
    # 128 distinct exact keys share one mask; pigeonhole forces hash collisions.
    # Every winner and NoMatch is checked; rejected high Rank keys cannot hide a
    # later matching key. Every candidate remains one whole source identity.
    rules = collision_rules()
    for port in range(130):
        yield Scenario(list(reversed(rules)), BASE | dict(dport=port))

    # A -> B -> C: C is disjoint from dynamic A but overlaps propagated B.
    # All priorities tie: explicit order then identity must drive propagation.
    chain = [logical(('and',('ct',2),('dport',100,100)),identity=10,order=0),
             logical(('dport',100,200),identity=20,order=1,action=1),
             logical(('dport',200,300),identity=30,order=1)]
    yield placed(list(reversed(chain)), BASE | dict(dport=250,ct=2), 0, 30)
    yield placed(chain, BASE | dict(dport=150,ct=2), 0, 20)
    # SNI applicability belongs to the whole rule, before Boolean evaluation.
    for published in (None,set(),{1003},{1004},{1020},{1003,1008,1010},{1014}):
        for sni in (None,'name','absent'):
            for expr in (('no_sni',), ('not',('no_sni',)),
                         ('or',('family',4),('no_sni',)),
                         ('and',('family',4),('no_sni',)),
                         ('not',('and',('family',6),('no_sni',)))):
                for mode in (0,1):
                    rules=[logical(expr,mode=mode),logical(('family',4),identity=20,priority=2,action=1)]
                    yield Scenario(rules,BASE | dict(lpi=published,sni=sni))
    # Cross index range splits, losing predicates, placement and cache guards.
    for limits in ((1,65534),(0,65535),(100,60000)):
        for sni in (None,'name','absent'):
            expr=('and',('and',('sport',*limits),('dport',*limits)),('no_sni',))
            rules=[logical(expr,mode=1),logical(('not',('no_sni',)),identity=20,priority=2),
                   logical(('family',4),identity=30,priority=3,action=1)]
            yield Scenario(rules,BASE | dict(lpi={1003},sni=sni,sport=123,dport=443))

    # T18: independent label-list semantics -> real rax -> complete rule result.
    # A shorter parent can beat a longer name, and same-action losers still
    # matter when a new name/list membership invalidates a previously hot cache.
    for published in (None,set(),{1003},{1004},{1020},{1003,1008,1010},{1004,1011,1020}):
        for state,name in ((None,'example.com'),('absent','example.com'),('name','EXAMPLE.COM'),
                           ('name','foo.example.com'),('name','x.foo.example.com'),
                           ('name','badexample.com'),('name','example.com.evil'),
                           ('name','xn--bcher-kva.example'),('name','other.test')):
            for expr in (('domain',0),('domain',1),('not',('domain',1)),
                         ('or',('family',4),('domain',0)),
                         ('and',('dport',1,65534),('domain',2)),
                         ('not',('and',('family',6),('domain',0))),
                         ('or',('domain',63),('domain',3))):
                for mode in (0,1):
                    rules=[logical(expr,identity=10,priority=1,mode=mode),
                           logical(('and',('domain',4),('lpi',1003)),identity=20,priority=2),
                           logical(('domain',2),identity=30,priority=3),
                           logical(('family',4),identity=40,priority=4,action=1)]
                    yield Scenario(rules,BASE | dict(lpi=published,sni=state,name=name,dport=443))
    yield Scenario([logical(('domain',2),identity=10,priority=1),
             logical(('domain',4),identity=20,priority=2)],
            BASE | dict(lpi={1003},sni='name',name='foo.example.com'),10)

    # Known disjoint family/protocol/device direction/address/port permits early
    # whole rules, including same-action competition and observe DROP winners.
    pairs = [(('family',6),('family',4)), (('protocol',6),('protocol',17)),
             (('direction',1),('direction',3)), (('src','203.0.113.0/24'),('src','192.0.2.0/24')),
             (('dst','203.0.113.0/24'),('dst','198.51.100.0/24')),
             (('sport',10,20),('sport',0,0)), (('dport',10,20),('dport',65535,65535))]
    for dynamic,static in pairs:
        yield placed([logical(('and',('ct',2),dynamic)),logical(static,identity=20,priority=2,mode=1)],
               BASE | dict(ct=2),20,0)
    yield placed([logical(('family',4),mode=1),logical(('ct',2),identity=20,priority=2)],
           BASE | dict(ct=2),10,20)
    # OR hull includes both arms; NOT of a false dynamic conjunction must widen.
    yield placed([logical(('and',('ct',2),('or',('dport',100,100),('dport',300,300)))),
            logical(('dport',300,300),identity=20,priority=2)], BASE | dict(dport=300,ct=1),0,20)
    yield placed([logical(('not',('and',('ct',2),('dport',100,100)))),
            logical(('dport',300,300),identity=20,priority=2)], BASE | dict(dport=300,ct=2),0,10)
    # Exhaust bounded proof through a long indirectly propagated chain. A final
    # disjoint rule conservatively defers; matching remains complete.
    long_chain=[logical(('and',('ct',2),('dport',0,1)),identity=100)]
    long_chain += [logical(('dport',i,i+1),identity=100+i,priority=i+1) for i in range(1,91)]
    long_chain += [logical(('dport',500,500),identity=1000,priority=1000)]
    yield placed(long_chain, BASE | dict(dport=500,ct=1),0,1000)

    # Calibrate every new leaf before generated comparisons. Literal outcomes
    # include both current endpoints, family mismatch, /0, /32, /128, and edges.
    cases = [
        (('family',4), {}, True), (('family',6), {}, False),
        (('protocol',17), {}, True), (('protocol',6), {}, False), (('protocol',1), {'protocol':1}, True),
        (('direction',3), {}, True), (('direction',1), {}, False), (('direction',1), {'direction':None}, None),
        (('network',1), {}, True), (('network',2), {}, False), (('network',1), {'network':None}, None),
        (('interface',9), {}, True), (('interface',10), {}, False), (('interface',9), {'interface':None}, None),
        (('src','192.0.2.0/24'), {}, True), (('src','198.51.100.0/24'), {}, False),
        (('dst','198.51.100.255/32'), {}, True), (('dst','192.0.2.0/24'), {}, False),
        (('src','0.0.0.0/0'), {}, True), (('src','2001:db8::/32'), {}, False),
        (('sport',0,0), {}, True), (('sport',1,65535), {}, False), (('sport',0,65535), {'sport':None,'dport':None}, None),
        (('dport',65535,65535), {}, True), (('dport',0,65534), {}, False), (('dport',0,65535), {'sport':None,'dport':None}, None),
        (('src','2001:db8::/127'), {'family':6,'src':'2001:db8::1','dst':'2001:db8:1::2'}, True),
        (('src','2001:db8::/127'), {'family':6,'src':'2001:db8::2','dst':'2001:db8:1::2'}, False),
        (('dst','2001:db8:1::2/128'), {'family':6,'src':'2001:db8::1','dst':'2001:db8:1::2'}, True),
        (('dst','::/0'), {'family':6,'src':'::1','dst':'2001:db8::'}, True),
    ]
    for expr, changes, truth in cases:
        facts = BASE | changes
        assert logical_truth(expr, facts) is truth
        yield Scenario([logical(expr)], facts, 10 if truth is True else 0)
        yield Scenario([logical(('not', expr))], facts, 10 if truth is False else 0)
    # Hand-calibrated CT leaves, independent availability, and mixed Rank.
    for state in (None, 1, 2, 3):
        for direction in (None, 1, 2):
            facts = BASE | dict(ct=state, flowdir=direction)
            for expr, hit in [(('ct',2),state==2), (('flowdir',2),direction==2),
                              (('not',('ct',2)),state in (1,3)),
                              (('or',('ct',2),('family',4)),True)]:
                yield Scenario([logical(expr)],facts,10 if hit else 0)
            dynamic=logical(('and',('ct',2),('flowdir',2)),priority=1)
            static=logical(('family',4),identity=11,priority=2,action=1)
            yield Scenario([static,dynamic],facts,10 if state==2 and direction==2 else 11)
            dynamic = dynamic | dict(mode=1)
            yield Scenario([static,dynamic],facts,10 if state==2 and direction==2 else 11)
            static = static | dict(priority=0)
            yield Scenario([dynamic,static],facts,11)
    # Full three-valued truth tables, including false AND unknown then NOT.
    truths = [False, True, None]
    and_expected = [[False,False,False],[False,True,None],[False,None,None]]
    or_expected = [[False,True,None],[True,True,True],[None,True,None]]
    for a in range(3):
        for b in range(3):
            facts = BASE | dict(network=[2,1,None][a], interface=[10,9,None][b])
            for op, table in [('and',and_expected), ('or',or_expected)]:
                expr = (op, ('network',1), ('interface',9))
                assert logical_truth(expr, facts) is table[a][b]
                yield Scenario([logical(expr)], facts, 10 if table[a][b] is True else 0)
                yield Scenario([logical(('not',expr))], facts, 10 if table[a][b] is False else 0)
    # Same-action competitors ensure action equality cannot hide wrong winners.
    expressions = [('or',('network',1),('dport',65535,65535)),
                   ('not',('interface',9)), ('and',('family',4),('sport',0,0))]
    rules = [logical(e, identity=i+20, priority=1, order=0, mode=i%2) for i,e in enumerate(expressions)]
    yield Scenario(list(reversed(rules)), BASE, 20)
    yield Scenario(rules, BASE | dict(network=None,dport=5), 22)
    yield Scenario(rules, BASE | dict(network=None,dport=5,interface=8), 21)
    yield Scenario(rules, BASE | dict(uid=None), 0)
    yield Scenario(rules, BASE | dict(uid=19), 0)
    # Deterministic AST generation, independent ordered evaluation, both endpoint
    # orientations and availability values; no compiled plan feeds expectations.
    rng = random.Random(257)
    leaves = [c[0] for c in cases] + [('ct',1),('ct',2),('ct',3),('flowdir',1),('flowdir',2),('lpi',1002),('lpi',1003),('lpi',1004)]
    def tree(depth):
        if not depth or rng.randrange(3)==0: return rng.choice(leaves)
        op = rng.choice(['and','or','not'])
        return (op, tree(depth-1)) if op=='not' else (op, tree(depth-1), tree(depth-1))
    for i in range(1200):
        rules = []
        for j in range(4):
            expr = tree(3)
            while len(encode(expr)) > 64: expr = tree(3)
            rules.append(logical(expr, identity=100+j, priority=rng.randrange(3),
                                 order=rng.randrange(3), action=rng.choice([1,2]), mode=rng.randrange(2)))
        facts = BASE | dict(lpi=rng.choice([None,set(),{1002},{1002,1003},{1004}]),ct=rng.choice([None,1,2,3]),flowdir=rng.choice([None,1,2]),
                            network=rng.choice([1,2,None]), interface=rng.choice([9,10,None]),
                            direction=rng.choice([1,3,None]), sport=rng.choice([0,1,65534,65535]),
                            dport=rng.choice([0,1,65534,65535]), protocol=rng.choice([6,17]))
        if i%3==0: facts.update(family=6,src='2001:db8::1',dst='2001:db8:1::2')
        if i%5==0: facts['src'],facts['dst']=facts['dst'],facts['src']
        if i%7==0: facts.update(sport=None,dport=None)
        yield Scenario(rules, facts)


def build_domains(lib):
    lib.product_domains_build.argtypes = [C.POINTER(DomainSource),C.POINTER(C.c_void_p)]
    lib.product_domains_match.argtypes = [C.c_void_p,C.c_char_p,C.c_size_t]
    lib.product_domains_match.restype = U64
    lib.product_domains_destroy.restype = None
    lib.product_domains_destroy.argtypes = [C.c_void_p]
    domains = DomainSource(list_count=64)
    for number, entries in DOMAIN_LISTS.items():
        for mode, name in entries:
            raw_name=name.encode('ascii')
            entry=domains.entries[domains.entry_count]
            entry.list=number;entry.mode=int(mode=='descendants');entry.length=len(raw_name)
            entry.name[:len(raw_name)]=raw_name;domains.entry_count+=1
    index=C.c_void_p()
    assert lib.product_domains_build(C.byref(domains),C.byref(index)) == 0
    return index


def bind_policy(lib, prepared):
    lib.product_l4_policy_default_budget.restype = Budget
    lib.product_l4_policy_compile_with_budget.argtypes = [C.c_void_p, C.POINTER(Rule), C.c_size_t, C.POINTER(Budget)]
    lib.product_l4_policy_compile.argtypes = [C.c_void_p, C.POINTER(Rule), C.c_size_t]
    lib.product_l4_policy_match.argtypes = [C.c_void_p, C.POINTER(Packet), C.POINTER(Result)]
    if prepared:
        lib.product_l4_policy_prepare.argtypes = [C.c_void_p,C.POINTER(Packet),C.c_void_p]
        lib.product_l4_policy_match_prepared_cached.argtypes = [C.c_void_p,C.c_void_p,
            C.POINTER(Packet),C.POINTER(CacheIdentity),C.c_int,C.POINTER(Result)]


def check_resources(lib):
    # Prove the LPI combinations actually exercise the advertised plans.
    for bounds, forced, expected_plan in [((1,6),False,(1,0,0)),
                                          ((1,65534),False,(0,1,0)),
                                          ((1,65534),True,(0,0,1))]:
        r=source(logical(('and',('and',('sport',*bounds),('dport',*bounds)),('lpi',1003))))
        view=C.create_string_buffer(128*1024);budget=lib.product_l4_policy_default_budget()
        if forced:budget.direct_entries=budget.factor_rules=0
        assert lib.product_l4_policy_compile_with_budget(view,C.byref(r),1,C.byref(budget))==0
        plan=Plan();lib.product_l4_policy_plan_resources(view,C.byref(plan))
        assert (plan.direct_rules,plan.factorized_rules,plan.residual_rules)==expected_plan

    rules = collision_rules()
    raw = (Rule*len(rules))(*(source(r) for r in rules))
    view = C.create_string_buffer(128*1024)
    assert lib.product_l4_policy_compile(view, raw, len(rules)) == 0
    resources = (U32*4)()
    lib.product_l4_policy_index_resources(view, resources)
    assert resources[0] == 1 and resources[1] == 128
    result = Result()
    assert lib.product_l4_policy_match(view, C.byref(packet(BASE | dict(dport=129))), C.byref(result)) == 0
    assert result.probes == 0 and result.key_probes <= 128
    assert result.subtable_probes + result.key_probes + result.probes + result.subject_probes <= resources[3]


def changed_facts(facts):
    return (
        facts,
        facts | dict(ct=None, flowdir=None, network=None, interface=None, direction=None, lpi=None),
        facts | dict(lpi={1002}),
        facts | dict(lpi={1002,1003}),
        facts | dict(lpi={1006}),
        facts | dict(lpi={1004,1006}),
        facts | dict(lpi={1008}),
        facts | dict(lpi={1003,1008,1010}),
        facts | dict(lpi={1007,1009}),
        facts | dict(lpi={1011}),
        facts | dict(lpi={1012,1014}),
        facts | dict(lpi={1013,1015}),
        facts | dict(lpi={1003,1008,1010,1014}),
        facts | dict(lpi={1016}),
        facts | dict(lpi={1016,1017}),
        facts | dict(lpi={1017,1018}),
        facts | dict(lpi={1019}),
        facts | dict(lpi={1020}),
        facts | dict(lpi={1016,1017,1018,1019,1020}),
        facts | dict(lpi={1003},sni=None),
        facts | dict(lpi={1003},sni="name"),
        facts | dict(lpi={1003},sni="absent"),
        facts | dict(lpi={1020},sni="absent"),
        facts | dict(lpi={1004},sni=None),
        facts | dict(lpi={1004},sni="name"),
        facts | dict(lpi={1004},sni="absent"),
        facts | dict(lpi={1004,1006},sni="absent"),
        facts | dict(lpi={1004,1011,1020},sni="name"),
        facts | dict(lpi={1003},sni="name",name="other.test"),
        facts | dict(lpi={1004},sni="name",name="foo.example.com"),
        facts | dict(lpi={1003},sni="name",name="badexample.com"),
        facts,
    )


def compare(lib, prepared, scenario_id, scenario):
    rules, facts, hand_winner, positions = scenario
    expected = ordered_reference(rules, facts)
    if hand_winner is not None:
        assert expected['rule_id'] == hand_winner, (rules, facts, expected, hand_winner)
    raw = (Rule*len(rules))(*(source(r) for r in rules))
    current = packet(facts)
    early_packet = packet(facts | dict(ct=None, flowdir=None, lpi=None, sni=None))
    if positions is not None:
        view = C.create_string_buffer(128*1024)
        assert lib.product_l4_policy_compile(view, raw, len(rules)) == 0
        for position, identity in enumerate(positions, 1):
            result = Result()
            assert lib.product_l4_policy_match_position(view, C.byref(current), position, C.byref(result)) == 0
            assert result.rule_id == identity, (position, identity, result.rule_id)

    # All three plans borrow the same const inputs. Each gets a new view and cache.
    changes = [(changed, current if changed is facts else packet(changed),
                expected if changed is facts else ordered_reference(rules, changed))
               for changed in changed_facts(facts)]
    comparisons = queries = 0
    for plan_id, path in enumerate(PLANS):
        # Public compiler owns its opaque output; the test never inspects it.
        view = C.create_string_buffer(128*1024)
        budget = lib.product_l4_policy_default_budget()
        if path != 'direct': budget.direct_entries = 0
        if path == 'residual': budget.factor_rules = 0
        assert lib.product_l4_policy_compile_with_budget(view, raw, len(rules), C.byref(budget)) == 0
        result = Result()
        assert lib.product_l4_policy_match(view, C.byref(current), C.byref(result)) == 0
        actual = {key: getattr(result, key) for key in expected}
        assert actual == expected, (rules, facts, expected, actual)
        # Compare actual split execution with identical inputs. A pre-flow
        # whole winner is final; only NoMatch runs the post-flow program.
        early = Result()
        assert lib.product_l4_policy_match_position(view, C.byref(early_packet), 1, C.byref(early)) == 0
        optimized = early
        if not early.evaluation:
            optimized = Result()
            assert lib.product_l4_policy_match_position(view, C.byref(current), 2, C.byref(optimized)) == 0
        assert {key: getattr(optimized, key) for key in expected} == expected, (rules, facts, expected, optimized.rule_id)
        if expected['rule_id']:
            assert result.evaluation == 1 and result.stage_verdict == (expected['actual_action'] == 2)
        else: assert result.evaluation == 0
        # T11: same complete result through cold and hot worker-private
        # queries, then availability/value changes against this same cache.
        cache = C.create_string_buffer(64*1024)
        # Keep the original serial revision even when shards run out of order.
        identity = CacheIdentity(1, scenario_id * len(PLANS) + plan_id + 1, 123, 1)
        for changed, changed_packet, wanted in changes:
            for repeat in range(2):
                cached = Result()
                assert lib.product_l4_policy_match_cached(cache, view, C.byref(changed_packet),
                    C.byref(identity), 0, C.byref(cached)) == 0
                assert {key:getattr(cached,key) for key in wanted} == wanted, (path,rules,changed,wanted,cached.rule_id)
                queries += 1
                if repeat: assert cached.probes == cached.key_probes == cached.subtable_probes == 0
        # Split queries share storage, never partial evidence or results.
        for repeat in range(2):
            pre = Result()
            assert lib.product_l4_policy_match_cached(cache,view,C.byref(early_packet),
                C.byref(identity),1,C.byref(pre)) == 0
            final = pre
            if not pre.evaluation:
                final = Result()
                assert lib.product_l4_policy_match_cached(cache,view,C.byref(current),
                    C.byref(identity),2,C.byref(final)) == 0
            assert {key:getattr(final,key) for key in expected} == expected
        if prepared:
            # The opaque query is borrowed from this protected immutable
            # view. Static facts stay fixed; POST receives current dynamic
            # producers, rather than the PRE packet's unknown facts.
            for repeat in range(2):
                query = C.create_string_buffer(256)
                assert lib.product_l4_policy_prepare(view,C.byref(early_packet),query) == 0
                pre = Result()
                assert lib.product_l4_policy_match_prepared_cached(cache,query,C.byref(early_packet),
                    C.byref(identity),1,C.byref(pre)) == 0
                final = pre
                if not pre.evaluation:
                    final = Result()
                    assert lib.product_l4_policy_match_prepared_cached(cache,query,C.byref(current),
                        C.byref(identity),2,C.byref(final)) == 0
                    assert final.subject_probes == 0
                assert {key:getattr(final,key) for key in expected} == expected
        comparisons += 1
    return comparisons, queries


def evaluate(lib, prepared, shard):
    global DOMAIN_BACKEND
    bind_policy(lib, prepared)
    index = build_domains(lib)
    DOMAIN_BACKEND = lambda name: lib.product_domains_match(index, name.encode('ascii'), len(name))
    completed = []
    comparisons = queries = 0
    try:
        if shard[0][0] == 0:
            check_resources(lib)
        for scenario_id, scenario in shard:
            try:
                winners, cached = compare(lib, prepared, scenario_id, scenario)
                assert winners == 3 and cached == 64 * winners, (winners, cached)
            except Exception as error:
                raise RuntimeError(f'{prepared=} scenario={scenario_id}') from error
            comparisons += winners
            queries += cached
            completed.append(scenario_id)
        return completed, comparisons, queries
    finally:
        DOMAIN_BACKEND = None
        lib.product_domains_destroy(index)


def verify(prepared, results):
    ids = []
    comparisons = queries = 0
    for completed, winners, cached in results:
        ids.extend(completed)
        comparisons += winners
        queries += cached
    assert sorted(ids) == list(range(SCENARIO_COUNT)), (prepared, len(ids), len(set(ids)))
    assert comparisons == 55_470 and queries == 3_550_080, (prepared, comparisons, queries)
    variant = 'root-batch prepared' if prepared else 'baseline'
    print(f'T06–T18 {variant} independent ordered, split, cold/hot and fact-change reference (three plans): {comparisons} complete winner comparisons PASS')
    return comparisons, queries


def run(lib, prepared=False):
    """Single-library entry point for callers supplying an existing CDLL."""
    verify(prepared, [evaluate(lib, prepared, list(enumerate(scenarios())))])


def libraries():
    fixtures = Path(os.environ.get('SAKAMOTO_HOST_FIXTURES_DIR', ROOT / 'build-output/host-tests/fixtures'))
    paths = (
        Path(os.environ.get('SAKAMOTO_POLICY_REF_BASE_SO', fixtures / 'libpolicy_reference_base.so')),
        Path(os.environ.get('SAKAMOTO_POLICY_REF_PREPARED_SO', fixtures / 'libpolicy_reference_prepared.so')),
    )
    if not all(path.is_file() for path in paths):
        raise FileNotFoundError(f'Both policy reference libraries are required: {paths}')
    if paths[0].samefile(paths[1]):
        raise ValueError('baseline and prepared must be distinct libraries')
    return tuple(path.resolve() for path in paths)


def load_worker(paths):
    global worker_libraries
    worker_libraries = [C.CDLL(str(paths[0])), C.CDLL(str(paths[1]))]
    if [hasattr(lib, 'product_l4_policy_prepare') for lib in worker_libraries] != [False, True]:
        raise RuntimeError(f'Expected baseline and prepared builds, in that order: {paths}')


def run_shard(shard):
    results = [evaluate(lib, bool(i), shard) for i, lib in enumerate(worker_libraries)]
    print(f'worker={os.getpid()} scenarios={shard[0][0]}..{shard[-1][0]} baseline+prepared PASS', flush=True)
    return results


def main():
    if not __debug__:
        raise RuntimeError('static reference requires Python assertions')
    workers = int(os.environ.get('SAKAMOTO_STATIC_REF_WORKERS', min(6, os.cpu_count() or 1)))
    numbered = list(enumerate(scenarios()))
    assert len(numbered) == SCENARIO_COUNT, len(numbered)
    paths = libraries()
    print(f'static reference: {workers} workers, {SHARD_COUNT} shards, {paths}', flush=True)
    with ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context('spawn'),
                             initializer=load_worker, initargs=(paths,)) as pool:
        jobs = []
        for i in range(SHARD_COUNT):
            start = i * SCENARIO_COUNT // SHARD_COUNT
            stop = (i + 1) * SCENARIO_COUNT // SHARD_COUNT
            jobs.append(pool.submit(run_shard, numbered[start:stop]))
        results = [job.result() for job in as_completed(jobs)]
    baseline = verify(False, (pair[0] for pair in results))
    prepared = verify(True, (pair[1] for pair in results))
    winners = baseline[0] + prepared[0]
    queries = baseline[1] + prepared[1]
    assert winners == 110_940 and queries == 7_100_160, (winners, queries)
    print(f'{winners} complete winner comparisons, {queries} changed-facts cached queries PASS')


if __name__ == '__main__':
    main()
