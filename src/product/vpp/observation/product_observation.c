/* SPDX-License-Identifier: AGPL-3.0-only */
#define _GNU_SOURCE
#include "product_observation.h"
#include "product_blocked_observation.h"
#include "product_flow_expiry.h"
#include "product_packet_graph.h"
#include <vlib/threads.h>
#include <vlib/file.h>
#include <vlib/unix/unix.h>
#include <vlibmemory/socket_api.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NO_SLOT UINT32_MAX
#define FLUSH_US UINT64_C (1000000)
#define FLUSH_BUDGET 64
/* The wire attribution has a 64-byte rule name between valid and padding.
 * Keep both directions' fixed fields here, including explicit ABI padding. */
typedef struct {
  uint64_t segment, start_packets, start_bytes, activity_utc_us;
  uint64_t policy_generation, policy_revision, policy_hash, winner;
  uint32_t uid, network;
  uint8_t declared_action, actual_action, mode, valid;
  uint32_t scope_id;
  uint64_t protocol_set;
  uint8_t protocols_available, scope_drop_reason, subject_kind, protocol_padding[5];
} observation_attribution_t;

enum { RULE_NAME_BYTES = sizeof (((product_observation_attribution_t *) 0)->name) };
_Static_assert (offsetof (observation_attribution_t, scope_id) ==
                offsetof (product_observation_attribution_t, name) &&
                offsetof (observation_attribution_t, protocol_set) + RULE_NAME_BYTES ==
                offsetof (product_observation_attribution_t, protocol_set) &&
                sizeof (observation_attribution_t) + RULE_NAME_BYTES ==
                sizeof (product_observation_attribution_t), "Split attribution layout");

/* Rule labels alone must not bring a kilobyte of target storage into RSS.
 * Both arenas use one-based links (zero = absent), recycled before virgin. */
typedef union {
  uint32_t next;
  uint8_t name[2][RULE_NAME_BYTES];
} observation_rules_t;

typedef union {
  uint32_t next;
  struct {
    product_flow_names_t names;
    product_flow_recognition_t recognition;
  };
} observation_detail_t;

typedef struct {
  uint64_t incarnation, exported_packets, exported_bytes, due;
  uint64_t activity_utc_us, activity_mono_us, sequence;
  uint64_t packets[2], bytes[2];
  uint32_t previous, next, names_revision, recognition_revision;
  uint32_t rules, detail;
  product_lpi_sample_t first;
  uint8_t last_direction, flow_direction, clock_changed;
  uint8_t sni_result, sni_stop, stop_reason, payload_packets[2];
  uint8_t result_count, request_mode, request_stop, request_reason;
  observation_attribution_t attribution[2];
} observation_slot_t;

_Static_assert (PRODUCT_LPI_MAX_ATTEMPTS <= UINT8_MAX, "Bounded payload counters");
_Static_assert (sizeof (observation_slot_t) == 320, "Observation hot budget");
_Static_assert (sizeof (observation_detail_t) == 1208, "Observation detail budget");

typedef struct {
  /* Do not share the queue head or arena free lists between worker lines. */
  _Alignas (64) product_flow_runtime_t *runtime;
  observation_slot_t *slots;
  observation_rules_t *rules;
  observation_detail_t *details;
  size_t slots_bytes, rules_bytes, details_bytes;
  uint32_t capacity, head, tail;
  uint32_t rules_used, rules_free, details_used, details_free;
  uint64_t generation;
  uint64_t frame_mono_us, frame_utc_us;
  uint8_t frame_depth, frame_utc_sampled, frame_utc_valid;
} observation_owner_t;
static observation_owner_t owners[PRODUCT_OBSERVATION_OWNERS];

static const uint8_t *
rule_name (const observation_owner_t *o, const observation_slot_t *s, unsigned side)
{
  static const uint8_t empty[RULE_NAME_BYTES];
  return s->rules ? o->rules[s->rules - 1].name[side] : empty;
}

static void
copy_attribution (const observation_owner_t *o, const observation_slot_t *s,
                  product_observation_attribution_t out[2])
{
  for (unsigned side = 0; side < 2; ++side) {
    const observation_attribution_t *a = &s->attribution[side];
    memcpy (&out[side], a, offsetof (observation_attribution_t, scope_id));
    memcpy (out[side].name, rule_name (o, s, side), RULE_NAME_BYTES);
    memcpy ((uint8_t *) &out[side] + offsetof (product_observation_attribution_t, scope_id),
            (const uint8_t *) a + offsetof (observation_attribution_t, scope_id),
            sizeof (*a) - offsetof (observation_attribution_t, scope_id));
  }
}

void product_observation_current (unsigned owner, uint32_t slot,
                                  uint64_t incarnation,
                                  product_observation_attribution_t out[2]) {
  if (!out) return;
  if (owner < PRODUCT_OBSERVATION_OWNERS && owners[owner].slots
      && slot < owners[owner].capacity) {
    const observation_slot_t *s = &owners[owner].slots[slot];
    if (s->incarnation == incarnation) {
      copy_attribution (&owners[owner], s, out);
      return;
    }
  }
  memset (out, 0, 2 * sizeof (*out));
}
static product_blocked_observation_t *blocked[PRODUCT_OBSERVATION_OWNERS];
static uint32_t blocked_capacity;
static product_observation_transport_t *transport;
static u32 listener_file = ~0U, peer_file = ~0U, negotiation_file = ~0U;
static int negotiation_fd = -1;
static uid_t consumer_uid;
static int claimed;
static char socket_path[sizeof (((struct sockaddr_un *) 0)->sun_path)];

static uint64_t observation_sample_utc_us (observation_owner_t *o, uint64_t mono_us);

void product_observation_dns (vlib_main_t *vm, const product_dns_observation_record_t *input) {
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (!transport || !input || owner >= PRODUCT_OBSERVATION_OWNERS ||
      input->generation != owners[owner].generation) return;
  product_dns_observation_record_t record = *input;
  record.length = product_dns_observation_wire_bytes (&record);
  record.version = product_dns_observation_wire_version (&record);
  record.flags = PRODUCT_OBSERVATION_DNS;
  record.owner = owner;
  observation_owner_t *o = &owners[owner];
  record.mono_us = o->frame_depth ? o->frame_mono_us
                                  : (uint64_t) (vlib_time_now (vm) * 1000000.0);
  uint64_t wall_us = observation_sample_utc_us (o, record.mono_us);
  if (wall_us)
    record.activity_utc_us = wall_us;
  (void) product_observation_publish (transport, owner * 2, &record, record.length);
}

static void remove_pending (observation_owner_t *o, uint32_t slot) {
  observation_slot_t *s = &o->slots[slot];
  if (!s->due) return;
  if (s->previous != NO_SLOT) o->slots[s->previous].next = s->next;
  else o->head = s->next;
  if (s->next != NO_SLOT) o->slots[s->next].previous = s->previous;
  else o->tail = s->previous;
  s->due = 0;
}
static void
release_detail (observation_owner_t *o, observation_slot_t *s)
{
  if (s->detail) {
    o->details[s->detail - 1].next = o->details_free;
    o->details_free = s->detail;
    s->detail = 0;
  }
}

static void
release_rules (observation_owner_t *o, observation_slot_t *s)
{
  if (s->rules) {
    o->rules[s->rules - 1].next = o->rules_free;
    o->rules_free = s->rules;
    s->rules = 0;
  }
}

static int prepare_slot (observation_owner_t *o, uint32_t slot, uint64_t incarnation) {
  observation_slot_t *s = &o->slots[slot];
  if (s->incarnation == incarnation) return 0;
  remove_pending (o, slot);
  release_detail (o, s);
  release_rules (o, s);
  memset (s, 0, sizeof (*s));
  s->incarnation = incarnation;
  return 1;
}

/* The common unnamed, single-label case stays entirely inline. Promotion
 * copies both projections at this packet boundary, never at delayed flush. */
static void
sync_features (observation_owner_t *o, observation_slot_t *s,
               const product_flow_entry_t *entry, int created)
{
  int names = created || s->names_revision != entry->names_revision;
  int recognition = created || s->recognition_revision != entry->recognition_revision;
  if (!names && !recognition) return;
  const product_http_flow_t *http = entry->http_state;
  const product_sni_state_t *sni = product_flow_sni (entry);
  const product_lpi_state_t *lpi = product_flow_lpi (entry);
  if (!s->detail && (sni->result == PRODUCT_SNI_NAME || lpi->result_count > 1 ||
                     (http && (http->has_recent_valid || entry->http.has_denied)))) {
    if (o->details_free) {
      s->detail = o->details_free;
      o->details_free = o->details[s->detail - 1].next;
    } else {
      if (o->details_used == o->capacity) abort ();
      s->detail = ++o->details_used;
    }
    names = recognition = 1;
  }
  if (s->detail) {
    observation_detail_t *d = &o->details[s->detail - 1];
    if (names) product_flow_names (entry, &d->names);
    if (recognition) product_flow_recognition (entry, &d->recognition);
  } else {
    if (names) {
      s->sni_result = sni->result;
      s->sni_stop = sni->stop;
      if (http) {
        s->request_mode = entry->http_mode;
        s->request_stop = product_flow_request_stop (entry);
        s->request_reason = http->has_current ? http->current.reason : 0;
      }
    }
    if (recognition) {
      s->payload_packets[0] = (uint8_t) lpi->payload_packets[0];
      s->payload_packets[1] = (uint8_t) lpi->payload_packets[1];
      s->result_count = lpi->result_count;
      if (s->result_count) s->first = lpi->sequence[0];
    }
  }
  s->stop_reason = lpi->stop_reason;
  s->names_revision = entry->names_revision;
  s->recognition_revision = entry->recognition_revision;
}

static void
copy_features (const observation_owner_t *o, const observation_slot_t *s,
               product_named_observation_record_t *record)
{
  if (s->detail) {
    const observation_detail_t *d = &o->details[s->detail - 1];
    record->names = d->names;
    record->recognition = d->recognition;
  } else {
    record->names = (product_flow_names_t) {
      .available = 1, .sni_result = s->sni_result, .sni_stop = s->sni_stop,
      .request_mode = s->request_mode, .request_stop = s->request_stop,
      .request_reason = s->request_reason,
    };
    record->recognition = (product_flow_recognition_t) {
      .available = 1, .count = s->result_count,
      .payload_packets = { s->payload_packets[0], s->payload_packets[1] },
    };
    if (s->result_count)
      record->recognition.sequence[0] = product_flow_recognition_result (s->first);
  }
  record->recognition.stop_reason = s->stop_reason;
}

static void export_record (unsigned owner, const product_flow_entry_t *entry,
                           uint32_t slot, uint8_t flags) {
  observation_owner_t *o = &owners[owner];
  if (!transport || !entry || slot >= o->capacity) return;
  observation_slot_t *s = &o->slots[slot];
  if (s->incarnation != entry->incarnation) return;
  if (s->sequence == UINT64_MAX) return; /* explicit lifetime cannot wrap */
  unsigned last_side = s->flow_direction == PRODUCT_FLOW_ENTRY_FLOW_DIRECTION_REPLY;
  const observation_attribution_t *last = &s->attribution[last_side];
  product_named_observation_record_t named;
  memset (&named, 0, sizeof (named));
  product_observation_record_t *r = &named.flow;
  *r = (product_observation_record_t) {
    .length = sizeof (named),
    .version = PRODUCT_FLOW_SUBJECT_VERSION,
    .flags = flags | (s->clock_changed ? PRODUCT_OBSERVATION_CLOCK_CHANGED : 0)
             | (entry->http.ct_fastpath_ever_promoted ? PRODUCT_OBSERVATION_CT_FASTPATH : 0),
    .owner = owner, .slot = slot, .uid = last->uid,
    .generation = o->generation, .incarnation = entry->incarnation,
    .sequence = ++s->sequence, .first_seen = entry->first_seen, .last_seen = s->activity_mono_us,
    .policy_revision = last->policy_revision, .winner = last->winner,
    .network = last->network, .family = entry->key.ip_family,
    .protocol = entry->key.protocol, .origin_direction = entry->flow_origin_device_direction,
    .last_direction = s->last_direction, .flow_direction = s->flow_direction,
    .end_reason = entry->end_reason,
    .subject_kind = entry->subject_kind,
    .activity_utc_us = s->activity_utc_us,
  };
  named.subject_id = entry->subject_id;
  named.subject_kind = entry->subject_kind;
  memcpy (r->packets, s->packets, sizeof (r->packets));
  memcpy (r->bytes, s->bytes, sizeof (r->bytes));
  copy_attribution (o, s, r->attribution);
  unsigned bytes = entry->key.ip_family == 4 ? 4 : 16;
  const uint8_t *orig = entry->origin_is_endpoint_a ? entry->key.address_a : entry->key.address_b;
  const uint8_t *reply = entry->origin_is_endpoint_a ? entry->key.address_b : entry->key.address_a;
  /* Canonical keys retain IPv4 in the final four bytes of the 16-byte field. */
  if (entry->key.ip_family == 4) { orig += 12; reply += 12; }
  memcpy (r->address, orig, bytes);
  memcpy (r->address + bytes, reply, bytes);
  if (entry->key.kind == PRODUCT_OWNER_KEY_L4_PORTS) {
    r->ports[0] = entry->origin_is_endpoint_a ? entry->key.transport.ports.a : entry->key.transport.ports.b;
    r->ports[1] = entry->origin_is_endpoint_a ? entry->key.transport.ports.b : entry->key.transport.ports.a;
  } else r->ports[0] = entry->key.transport.query.identifier;
  copy_features (o, s, &named);
  (void) product_observation_publish (transport, owner * 2, &named, r->length);
  /* A failed attempt is lost evidence, not a retry obligation. Later real
   * growth still carries the full cumulative value; loss remains in health. */
  s->exported_packets = s->packets[0] + s->packets[1];
  s->exported_bytes = s->bytes[0] + s->bytes[1];
  remove_pending (o, slot);
}

void
product_observation_ct_fastpath_promoted (vlib_main_t *vm,
                                          const product_flow_entry_t *entry,
                                          uint32_t slot)
{
  if (!transport || !vm || !vm->thread_index || !entry)
    return;
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_OBSERVATION_OWNERS)
    return;
  observation_owner_t *o = &owners[owner];
  if (slot >= o->capacity || o->slots[slot].incarnation != entry->incarnation)
    return;
  export_record (owner, entry, slot, 0);
}

/* Protocol bits always come from the flow, not the policy context. Compare
 * every other segment byte, including the two explicit padding fields. */
static int
same_attribution (const observation_owner_t *o, const observation_slot_t *s, unsigned side,
                  const product_observation_attribution_t *context,
                  const product_flow_entry_t *entry)
{
  const observation_attribution_t *a = &s->attribution[side];
  const product_lpi_state_t *lpi = product_flow_lpi (entry);
  size_t first = offsetof (observation_attribution_t, policy_generation);
  return a->protocol_set == lpi->protocols &&
    a->protocols_available == lpi->available &&
    a->scope_id == context->scope_id &&
    a->scope_drop_reason == context->scope_drop_reason &&
    a->subject_kind == context->subject_kind &&
    !memcmp ((const uint8_t *) a + first, (const uint8_t *) context + first,
             offsetof (observation_attribution_t, scope_id) - first) &&
    !memcmp (a->protocol_padding, context->protocol_padding, sizeof a->protocol_padding) &&
    !memcmp (rule_name (o, s, side), context->name, RULE_NAME_BYTES);
}

static void
set_attribution (observation_owner_t *o, observation_slot_t *s, unsigned side,
                 const product_observation_attribution_t *context)
{
  observation_attribution_t *a = &s->attribution[side];
  memcpy (a, context, offsetof (observation_attribution_t, scope_id));
  a->scope_id = context->scope_id;
  a->scope_drop_reason = context->scope_drop_reason;
  a->subject_kind = context->subject_kind;
  memcpy (a->protocol_padding, context->protocol_padding, sizeof a->protocol_padding);
  static const uint8_t empty[RULE_NAME_BYTES];
  int named = memcmp (context->name, empty, sizeof empty) != 0;
  if (!s->rules) {
    if (!named) return;
    if (o->rules_free) {
      s->rules = o->rules_free;
      o->rules_free = o->rules[s->rules - 1].next;
    } else {
      if (o->rules_used == o->capacity) abort ();
      s->rules = ++o->rules_used;
    }
    memset (o->rules[s->rules - 1].name[!side], 0, RULE_NAME_BYTES);
  }
  memcpy (o->rules[s->rules - 1].name[side], context->name, RULE_NAME_BYTES);
  if (!named && !memcmp (rule_name (o, s, !side), empty, sizeof empty))
    release_rules (o, s);
}

static inline uint64_t
observation_sample_utc_us (observation_owner_t *o, uint64_t mono_us)
{
  if (o->frame_depth)
    {
      if (!o->frame_utc_sampled)
        {
          struct timespec wall;
          o->frame_utc_sampled = 1;
          if (!clock_gettime (CLOCK_REALTIME, &wall) && wall.tv_sec >= 0)
            {
              o->frame_utc_us =
                (uint64_t) wall.tv_sec * UINT64_C (1000000) + wall.tv_nsec / 1000;
              o->frame_utc_valid = 1;
            }
          else
            {
              o->frame_utc_us = 0;
              o->frame_utc_valid = 0;
            }
        }
      if (!o->frame_utc_valid)
        return 0;
      return o->frame_utc_us +
             (mono_us > o->frame_mono_us ? mono_us - o->frame_mono_us : 0);
    }
  struct timespec wall;
  if (!clock_gettime (CLOCK_REALTIME, &wall) && wall.tv_sec >= 0)
    return (uint64_t) wall.tv_sec * UINT64_C (1000000) + wall.tv_nsec / 1000;
  return 0;
}

void
product_observation_frame_begin (vlib_main_t *vm, uint64_t frame_mono_us)
{
  if (!vm || !vm->thread_index)
    return;
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_OBSERVATION_OWNERS)
    return;
  observation_owner_t *o = &owners[owner];
  if (o->frame_depth == 0)
    {
      o->frame_mono_us = frame_mono_us;
      o->frame_utc_us = 0;
      o->frame_utc_sampled = 0;
      o->frame_utc_valid = 0;
    }
  ASSERT (o->frame_depth < UINT8_MAX);
  o->frame_depth++;
}

void
product_observation_frame_end (vlib_main_t *vm)
{
  if (!vm || !vm->thread_index)
    return;
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_OBSERVATION_OWNERS)
    return;
  observation_owner_t *o = &owners[owner];
  if (!o->frame_depth || --o->frame_depth != 0)
    return;
  o->frame_utc_sampled = 0;
  o->frame_utc_valid = 0;
}

uint64_t
product_observation_frame_mono_us (vlib_main_t *vm)
{
  if (vm && vm->thread_index)
    {
      unsigned owner = vlib_get_worker_index (vm->thread_index);
      if (owner < PRODUCT_OBSERVATION_OWNERS && owners[owner].frame_depth)
        return owners[owner].frame_mono_us;
    }
  return (uint64_t) (vlib_time_now (vm) * 1000000.0);
}

int
product_observation_active (void)
{
  return transport != NULL;
}

void product_observation_observed (vlib_main_t *vm, const product_flow_entry_t *entry,
                                   uint32_t slot,
                                   const product_observation_attribution_t *context) {
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_OBSERVATION_OWNERS || !entry || !transport || !context) return;
  observation_owner_t *o = &owners[owner];
  if (slot >= o->capacity) return;
  observation_slot_t *s = &o->slots[slot];
  uint32_t previous_head = o->head;
  int created = prepare_slot (o, slot, entry->incarnation);
  unsigned side = entry->last_flow_direction == PRODUCT_FLOW_ENTRY_FLOW_DIRECTION_REPLY;
  observation_attribution_t *a = &s->attribution[side];
  /* The Flow tracker already processed this packet to produce policy inputs.
   * Observation accounting is independent: export its exact previous cumulative
   * boundary before adding this packet under its final logical winner. */
  int changed = !a->segment || !same_attribution (o, s, side, context, entry);
  if (changed) {
    if (a->segment) export_record (owner, entry, slot, 0);
    uint64_t next = a->segment == UINT64_MAX ? UINT64_MAX : a->segment + 1;
    set_attribution (o, s, side, context);
    const product_lpi_state_t *lpi = product_flow_lpi (entry);
    a->protocol_set = lpi->protocols;
    a->protocols_available = lpi->available;
    a->segment = next;
    a->start_packets = s->packets[side]; a->start_bytes = s->bytes[side];
    if (next == UINT64_MAX) a->valid = 0; /* no identifier reuse at exhaustion */
  }
  /* Copy only after the previous attribution boundary was exported. */
  sync_features (o, s, entry, created);
  memcpy (s->packets, entry->side_packets, sizeof (s->packets));
  memcpy (s->bytes, entry->side_bytes, sizeof (s->bytes));
  s->last_direction = entry->last_device_direction;
  s->flow_direction = entry->last_flow_direction;
  /* Only real packet activity samples wall time. Pending flush and END retain
   * the sample even across a wall-clock step or a long idle timeout. */
  uint64_t utc = observation_sample_utc_us (o, entry->last_seen);
  if (s->activity_utc_us && entry->last_seen >= s->activity_mono_us) {
    uint64_t expected = s->activity_utc_us + entry->last_seen - s->activity_mono_us;
    uint64_t difference = utc > expected ? utc - expected : expected - utc;
    if (difference > UINT64_C (1000000)) s->clock_changed = 1;
  }
  s->activity_utc_us = utc; s->activity_mono_us = entry->last_seen;
  a->activity_utc_us = utc;
  if (created || changed || entry->packets - s->exported_packets >= 32
      || entry->bytes - s->exported_bytes >= 65536) {
    export_record (owner, entry, slot, created ? PRODUCT_OBSERVATION_CREATE : 0);
  } else if (!s->due) {
    uint64_t now_us = o->frame_depth ? o->frame_mono_us
      : (uint64_t) (vlib_time_now (vm) * 1000000.0);
    s->due = now_us + FLUSH_US;
    s->previous = o->tail; s->next = NO_SLOT;
    if (o->tail != NO_SLOT) o->slots[o->tail].next = slot;
    else o->head = slot;
    o->tail = slot;
  }
  /* Appending behind an existing sample cannot move the next wake. */
  if (previous_head != o->head) product_flow_expiry_changed (vm);
}
void product_observation_end (vlib_main_t *vm, const product_flow_entry_t *entry,
                              uint32_t slot) {
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_OBSERVATION_OWNERS) return;
  observation_owner_t *o = &owners[owner];
  if (transport && entry && slot < o->capacity) {
    int created = prepare_slot (o, slot, entry->incarnation);
    observation_slot_t *s = &o->slots[slot];
    if (created) sync_features (o, s, entry, 1);
    /* END retains the last packet's names; only the terminal LPI stop
     * accompanies that sample. No flush re-reads live feature state. */
    s->stop_reason = product_flow_lpi (entry)->stop_reason;
    export_record (owner, entry, slot, PRODUCT_OBSERVATION_END |
                   (created ? PRODUCT_OBSERVATION_CREATE : 0));
    remove_pending (o, slot);
    release_detail (o, s);
    /* current() may still copy either direction until incarnation reuse. */
  }
  product_flow_expiry_changed (vm);
}
static void blocked_emit (void *context, const product_observation_record_t *record) {
  unsigned owner = (unsigned) (uintptr_t) context;
  if (transport) (void) product_observation_publish (transport, owner * 2 + 1,
                                                     record, record->length);
}
void product_observation_blocked (vlib_main_t *vm,
  const product_owner_assignment_t *assignment, uint32_t uid, uint32_t network,
  uint8_t device_direction, uint32_t bytes,
  const product_observation_attribution_t *context) {
  product_observation_blocked_subject (
    vm, assignment, uid, 0, context ? context->subject_kind : 0,
    network, device_direction, bytes, context);
}
void product_observation_blocked_subject (vlib_main_t *vm,
  const product_owner_assignment_t *assignment, uint32_t uid,
  uint64_t subject_id, uint8_t subject_kind, uint32_t network,
  uint8_t device_direction, uint32_t bytes,
  const product_observation_attribution_t *context) {
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_OBSERVATION_OWNERS || !transport || !blocked[owner]) return;
  observation_owner_t *o = &owners[owner];
  uint64_t mono = o->frame_depth ? o->frame_mono_us
    : (uint64_t) (vlib_time_now (vm) * 1000000.0);
  uint64_t utc = observation_sample_utc_us (o, mono);
  uint64_t old_misses = product_blocked_observation_misses (blocked[owner]);
  product_blocked_observation_observe_subject (
    blocked[owner], assignment, uid, subject_id, subject_kind, network,
    device_direction, bytes, mono, utc, context);
  if (product_blocked_observation_misses (blocked[owner]) != old_misses)
    product_observation_allocation_lost (transport, owner * 2 + 1);
  product_flow_expiry_changed (vm);
}
uint64_t product_observation_deadline (unsigned owner) {
  if (owner >= PRODUCT_OBSERVATION_OWNERS || !transport) return UINT64_MAX;
  uint64_t flow = owners[owner].head == NO_SLOT ? UINT64_MAX
    : owners[owner].slots[owners[owner].head].due;
  uint64_t early = product_blocked_observation_deadline (blocked[owner]);
  return flow < early ? flow : early;
}
void product_observation_flush_due (vlib_main_t *vm, uint64_t now) {
  unsigned owner = vlib_get_worker_index (vm->thread_index);
  if (owner >= PRODUCT_OBSERVATION_OWNERS || !transport) return;
  observation_owner_t *o = &owners[owner];
  for (unsigned i = 0; i < FLUSH_BUDGET && o->head != NO_SLOT; i++) {
    uint32_t slot = o->head;
    if (o->slots[slot].due > now) break;
    const product_flow_entry_t *entry = product_flow_runtime_entry (o->runtime, slot);
    if (entry && entry->linked && entry->incarnation == o->slots[slot].incarnation)
      export_record (owner, entry, slot, 0);
    else remove_pending (o, slot);
  }
  product_blocked_observation_flush_due (blocked[owner], now, FLUSH_BUDGET);
}
void product_observation_basic (vlib_main_t *vm, unsigned outcome, uint32_t bytes) {
  if (vm->thread_index && transport)
    product_observation_account (transport, vlib_get_worker_index (vm->thread_index), outcome, bytes);
}
void product_observation_basic_batch (vlib_main_t *vm, const uint64_t packets[3],
                                      const uint64_t bytes[3]) {
  if (vm->thread_index && transport)
    product_observation_account_batch (transport, vlib_get_worker_index (vm->thread_index),
                                       packets, bytes);
}
void product_observation_status (product_observation_status_t *status) {
  product_observation_transport_status (transport, status);
  if (transport) status->owners = product_packet_graph_worker_count ();
  status->blocked_capacity = blocked_capacity;
  for (unsigned i = 0; i < product_packet_graph_worker_count (); i++) {
    status->blocked_active[i] = product_blocked_observation_active (blocked[i]);
    status->blocked_capacity_misses[i] = product_blocked_observation_misses (blocked[i]);
    status->blocked_retired[i] = product_blocked_observation_retired (blocked[i]);
  }
}

static void close_peer (void) {
  if (peer_file != ~0U) clib_file_del_by_index (&file_main, peer_file);
  peer_file = ~0U;
  struct itimerspec timer = {0};
  if (negotiation_fd >= 0) (void) timerfd_settime (negotiation_fd, 0, &timer, NULL);
}
static clib_error_t *negotiation_expired (clib_file_t *file) {
  uint64_t count;
  ssize_t received;
  do received = read (file->file_descriptor, &count, sizeof (count));
  while (received < 0 && errno == EINTR);
  if (received == sizeof (count) && !claimed) close_peer ();
  return NULL;
}

static clib_error_t *peer_ready (clib_file_t *file) {
  if (!claimed) {
    vlib_worker_thread_barrier_sync (vlib_get_main ());
    int result = product_observation_offer (transport, file->file_descriptor);
    vlib_worker_thread_barrier_release (vlib_get_main ());
    if (result > 0) return NULL;
    if (!result) {
      struct itimerspec timer = {0};
      (void) timerfd_settime (negotiation_fd, 0, &timer, NULL);
      claimed = 1; product_observation_connected (transport, 1); return NULL;
    }
  }
  product_observation_connected (transport, 0);
  close_peer ();
  return NULL;
}
static clib_error_t *accept_ready (clib_file_t *file) {
  int fd = accept4 (file->file_descriptor, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
  if (fd < 0) return NULL;
  struct ucred credential;
  socklen_t size = sizeof (credential);
  if (claimed || peer_file != ~0U || getsockopt (fd, SOL_SOCKET, SO_PEERCRED, &credential, &size)
      || size != sizeof (credential) || credential.uid != consumer_uid) { close (fd); return NULL; }
  clib_file_t peer = { .file_descriptor = fd, .read_function = peer_ready,
    .error_function = peer_ready, .polling_thread_index = 0,
    .description = format (0, "product-observation-consumer%c", 0) };
  peer_file = clib_file_add (&file_main, &peer);
  /* Bound an authenticated but silent proposal without consuming the
   * generation's sole successful claim or involving packet workers. */
  struct itimerspec timer = { .it_value = { .tv_sec = 2 } };
  if (timerfd_settime (negotiation_fd, 0, &timer, NULL)) close_peer ();
  return NULL;
}
void product_observation_quiesce (void) {
  /* Graph lifecycle holds its worker barrier; consumer mapping is separately
   * owned by its memfd reference and is never reset or recycled here. */
  if (transport) product_observation_connected (transport, 0);
  close_peer ();
  if (negotiation_file != ~0U) clib_file_del_by_index (&file_main, negotiation_file);
  negotiation_file = ~0U; negotiation_fd = -1;
  if (listener_file != ~0U) clib_file_del_by_index (&file_main, listener_file);
  peer_file = listener_file = ~0U;
  for (unsigned i = 0; i < PRODUCT_OBSERVATION_OWNERS; i++)
    {
      owners[i].frame_depth = 0;
      owners[i].frame_utc_sampled = 0;
      owners[i].frame_utc_valid = 0;
    }
  if (socket_path[0]) unlink (socket_path);
  socket_path[0] = 0;
}
void product_observation_unbind (void) {
  product_observation_quiesce ();
  product_observation_transport_destroy (transport); transport = NULL;
  for (unsigned i = 0; i < PRODUCT_OBSERVATION_OWNERS; i++) {
    if (owners[i].details && owners[i].details_bytes)
      munmap (owners[i].details, owners[i].details_bytes);
    if (owners[i].rules && owners[i].rules_bytes)
      munmap (owners[i].rules, owners[i].rules_bytes);
    if (owners[i].slots && owners[i].slots_bytes)
      munmap (owners[i].slots, owners[i].slots_bytes);
    memset (&owners[i], 0, sizeof (owners[i]));
    owners[i].head = owners[i].tail = NO_SLOT;
    product_blocked_observation_destroy (blocked[i]); blocked[i] = NULL;
  }
  blocked_capacity = 0;
  claimed = 0;
}

/* A virgin slot has no pending deadline, rule or detail. prepare_slot
 * initializes just that incarnation; flush_due walks only the pending list. */
static void *map_observation_arena (size_t bytes) {
  void *p = mmap (NULL, bytes, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? NULL : p;
}

int product_observation_bind (uint64_t generation, product_flow_runtime_t **runtimes) {
  product_observation_unbind ();
  if (!runtimes) return 1;
  uint32_t capacity = product_flow_runtime_snapshot (runtimes[0]).capacity;
  blocked_capacity = capacity < 1024 ? capacity : 1024;
  transport = product_observation_transport_create_for_owners (
    generation, capacity, product_packet_graph_worker_count ());
  if (!transport) goto fail;
  for (unsigned i = 0; i < product_packet_graph_worker_count (); i++) {
    owners[i].runtime = runtimes[i]; owners[i].capacity = capacity; owners[i].generation = generation;
    owners[i].slots_bytes = (size_t) capacity * sizeof (*owners[i].slots);
    owners[i].rules_bytes = (size_t) capacity * sizeof (*owners[i].rules);
    owners[i].details_bytes = (size_t) capacity * sizeof (*owners[i].details);
    owners[i].slots = map_observation_arena (owners[i].slots_bytes);
    owners[i].rules = map_observation_arena (owners[i].rules_bytes);
    owners[i].details = map_observation_arena (owners[i].details_bytes);
    blocked[i] = product_blocked_observation_create (
      blocked_capacity, generation, i, blocked_emit, (void *) (uintptr_t) i);
    if (!owners[i].slots || !owners[i].rules || !owners[i].details || !blocked[i]
        || product_flow_runtime_snapshot (runtimes[i]).capacity != capacity) goto fail;
  }
  const char *api = (const char *) socket_main.socket_name;
  if (!api || strlen (api) + 4 >= sizeof (socket_path)) goto fail;
  char parent[sizeof (socket_path)];
  strcpy (parent, api);
  char *slash = strrchr (parent, '/');
  if (!slash || slash == parent) goto fail;
  *slash = 0;
  struct stat st;
  if (stat (parent, &st) || !S_ISDIR (st.st_mode) || (st.st_mode & 0022)) goto fail;
  consumer_uid = st.st_uid;
  struct sockaddr_un address = { .sun_family = AF_UNIX };
  snprintf (address.sun_path, sizeof (address.sun_path), "%s.obs", api);
  struct stat stale_st;
  if (!lstat (address.sun_path, &stale_st))
    {
      if (!S_ISSOCK (stale_st.st_mode) || unlink (address.sun_path))
        goto fail;
    }
  int fd = socket (AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) goto fail;
  if (bind (fd, (struct sockaddr *) &address, sizeof (address))) { close (fd); goto fail; }
  strcpy (socket_path, address.sun_path);
  if ((geteuid () != consumer_uid && chown (socket_path, consumer_uid, st.st_gid))
      || chmod (socket_path, 0600) || listen (fd, 1)) { close (fd); goto fail; }
  clib_file_t listener = { .file_descriptor = fd, .read_function = accept_ready,
    .polling_thread_index = 0, .description = format (0, "product-observation-listener%c", 0) };
  listener_file = clib_file_add (&file_main, &listener);
  negotiation_fd = timerfd_create (CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (negotiation_fd < 0) goto fail;
  clib_file_t deadline = { .file_descriptor = negotiation_fd,
    .read_function = negotiation_expired, .polling_thread_index = 0,
    .description = format (0, "product-observation-negotiation%c", 0) };
  negotiation_file = clib_file_add (&file_main, &deadline);
  return 1;
fail:
  product_observation_unbind ();
  return 0;
}

static clib_error_t *show_observation (vlib_main_t *vm, unformat_input_t *input,
                                      vlib_cli_command_t *command) {
  (void) input; (void) command;
  product_observation_status_t s;
  product_observation_status (&s);
  vlib_cli_output (vm, "observation.generation=%llu connected=%u bytes=%llu capacity=%u version=%u",
    (unsigned long long) s.generation, s.connected, (unsigned long long) s.mapping_bytes,
    s.flow_capacity, s.version);
  for (unsigned i = 0; i < 2 * s.owners; i++) {
    product_observation_channel_status_t *c = &s.channels[i];
    vlib_cli_output (vm, "observation.channel=%u attempted=%llu published=%llu full=%llu consumed=%llu occupancy=%u capacity=%u allow_packets=%llu allow_bytes=%llu drop_packets=%llu drop_bytes=%llu runtime_packets=%llu runtime_bytes=%llu notifications=%llu notify_errors=%llu",
      i, (unsigned long long) c->attempted, (unsigned long long) c->published,
      (unsigned long long) c->full, (unsigned long long) c->consumed, c->occupancy, c->capacity,
      (unsigned long long) c->basic_packets[0], (unsigned long long) c->basic_bytes[0],
      (unsigned long long) c->basic_packets[1], (unsigned long long) c->basic_bytes[1],
      (unsigned long long) c->basic_packets[2], (unsigned long long) c->basic_bytes[2],
      (unsigned long long) c->notifications, (unsigned long long) c->notify_errors);
  }
  return NULL;
}
VLIB_CLI_COMMAND (product_observation_show, static) = {
  .path = "show product observation", .function = show_observation,
};
