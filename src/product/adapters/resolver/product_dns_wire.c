/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_response.h"
#include "product_dns_routing.h"
#include "product_cares.h"
#include <string.h>

product_dns_resources_t product_dns_resources (void)
{
  size_t bytes, operations;
  product_cares_memory_status (&bytes, &operations);
  return (product_dns_resources_t) { bytes, operations };
}

static int product_dns_name_representable (const char *name, size_t len)
{
  if (!name || !len)
    return 0;
  if (len == 1 && name[0] == '.')
    return 1;
  if (len > 253)
    return 0;
  size_t label_len = 0;
  for (size_t i = 0; i < len; ++i)
    {
      unsigned char c = (unsigned char) name[i];
      if (c == '.')
        {
          if (label_len == 0)
            return 0;
          label_len = 0;
          continue;
        }
      /* Reject c-ares backslash escapes (e.g. embedded dot in wire label),
       * whitespace, control chars, and non-ASCII bytes. */
      if (c == '\\' || c <= 0x20U || c >= 0x7fU)
        return 0;
      if (++label_len > 63)
        return 0;
    }
  return label_len > 0;
}

void product_dns_decode_query (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, product_dns_query_t *out)
{
  if (product_cares_memory_begin (PRODUCT_DNS_CODEC_BYTES))
    { out->coverage = PRODUCT_DNS_CAPACITY; return; }
  ares_dns_record_t *record = NULL;
  ares_status_t status = product_cares_parse (wire, length, &record);
  out->coverage = status == ARES_ENOMEM ? PRODUCT_DNS_CAPACITY : PRODUCT_DNS_MALFORMED;
  if (status == ARES_SUCCESS && ares_dns_record_query_cnt (record) == 1)
    {
      const char *name = NULL;
      ares_dns_rec_type_t type;
      ares_dns_class_t dnsclass;
      status = ares_dns_record_query_get (record, 0, &name, &type, &dnsclass);
      if (status == ARES_SUCCESS && name && strlen (name) < sizeof (out->name))
        {
          out->qtype = type;
          out->qclass = dnsclass;
          out->name_length = strlen (name);
          memcpy (out->name, name, out->name_length + 1);
          /* c-ares represents the valid DNS root as an empty string. Keep an
           * explicit root QName distinct from missing/unrepresentable facts. */
          if (!out->name_length)
            { out->name[0] = '.'; out->name[1] = 0; out->name_length = 1; }
          out->coverage = PRODUCT_DNS_QUERY_COMPLETE;
          for (size_t i = 0; i < ares_dns_record_rr_cnt (record, ARES_SECTION_ADDITIONAL); ++i)
            {
              const ares_dns_rr_t *rr = ares_dns_record_rr_get_const (record, ARES_SECTION_ADDITIONAL, i);
              if (ares_dns_rr_get_type (rr) != ARES_REC_TYPE_OPT) continue;
              if (out->edns_present)
                { out->coverage = PRODUCT_DNS_MALFORMED; break; }
              out->edns_present = 1;
              out->udp_capacity = ares_dns_rr_get_u16 (rr, ARES_RR_OPT_UDP_SIZE);
              if (out->udp_capacity < 512) out->udp_capacity = 512;
              out->edns_flags = ares_dns_rr_get_u16 (rr, ARES_RR_OPT_FLAGS);
            }
          if (out->coverage == PRODUCT_DNS_QUERY_COMPLETE &&
              out->caller == PRODUCT_DNS_CALLER_PLATFORM_APP && context->domains_available &&
              product_dns_name_representable (out->name, out->name_length))
            {
              out->packet.domain_available = 1;
              out->packet.domain_lists = 0;
            }
        }
      else if (status == ARES_SUCCESS) out->coverage = PRODUCT_DNS_UNSUPPORTED;
    }
  ares_dns_record_destroy (record);
  size_t unreleased = 0;
  out->codec_peak_bytes = product_cares_memory_end (&unreleased);
  if (unreleased)
    {
      out->coverage = PRODUCT_DNS_MALFORMED;
      out->packet.domain_available = 0;
      out->packet.domain_lists = 0;
    }
}


static int add_name (product_dns_response_t *out, const char *name, unsigned source)
{
  if (!name || strlen (name) >= sizeof (out->names[0].name)) return 0;
  if (out->name_count == PRODUCT_DNS_NAMES) return 0;
  product_dns_name_t *candidate = &out->names[out->name_count++];
  candidate->source = source;
  candidate->length = strlen (name);
  memcpy (candidate->name, name, candidate->length + 1);
  if (!candidate->length)
    { candidate->name[0] = '.'; candidate->name[1] = 0; candidate->length = 1; }
  return 1;
}

static void prepare_chain (ares_dns_record_t *record, product_dns_response_t *out)
{
  (void) add_name (out, out->question.name, 0);
  unsigned chain_class = out->question.qclass;
  for (;;)
    {
      const char *current = out->names[out->name_count - 1].name, *target = NULL;
      for (size_t i = 0; i < ares_dns_record_rr_cnt (record, ARES_SECTION_ANSWER); ++i)
        {
          const ares_dns_rr_t *rr = ares_dns_record_rr_get_const (record, ARES_SECTION_ANSWER, i);
          if (ares_dns_rr_get_type (rr) != ARES_REC_TYPE_CNAME ||
              (out->question.qclass != ARES_CLASS_ANY &&
               ares_dns_rr_get_class (rr) != out->question.qclass) ||
              !product_dns_same_name (ares_dns_rr_get_name (rr), current)) continue;
          unsigned rr_class = ares_dns_rr_get_class (rr);
          if (out->question.qclass == ARES_CLASS_ANY && out->name_count > 1 &&
              rr_class != chain_class) continue;
          if (target && rr_class != chain_class)
            { out->question.coverage = PRODUCT_DNS_UNSUPPORTED; out->chain_status = 2; return; }
          const char *next = ares_dns_rr_get_str (rr, ARES_RR_CNAME_CNAME);
          if (target && !product_dns_same_name (target, next))
            { out->question.coverage = PRODUCT_DNS_MALFORMED; out->chain_status = 2; return; }
          target = next;
          chain_class = rr_class;
        }
      if (!target) return;
      for (unsigned i = 0; i < out->name_count; ++i)
        if (product_dns_same_name (out->names[i].name, *target ? target : "."))
          { out->question.coverage = PRODUCT_DNS_MALFORMED; out->chain_status = 1; return; }
      if (!add_name (out, target, 1))
        { out->question.coverage = PRODUCT_DNS_CAPACITY; out->chain_status = 3; return; }
    }
}

void product_dns_decode_response (const uint8_t *wire, size_t length, product_dns_response_t *out)
{
  if (product_cares_memory_begin (PRODUCT_DNS_CODEC_BYTES))
    { out->question.coverage = PRODUCT_DNS_CAPACITY; return; }
  ares_dns_record_t *record = NULL;
  ares_status_t status = product_cares_parse (wire, length, &record);
  if (status == ARES_ENOMEM) out->question.coverage = PRODUCT_DNS_CAPACITY;
  if (status == ARES_SUCCESS)
    {
      out->rcode = ares_dns_record_get_rcode (record);
      const char *name = NULL;
      ares_dns_rec_type_t type;
      ares_dns_class_t dnsclass;
      status = ares_dns_record_query_get (record, 0, &name, &type, &dnsclass);
      if (status == ARES_SUCCESS && name && strlen (name) < sizeof (out->question.name))
        {
          out->question.name_length = strlen (name);
          memcpy (out->question.name, name, out->question.name_length + 1);
          if (!out->question.name_length)
            { strcpy (out->question.name, "."); out->question.name_length = 1; }
          out->question.qtype = type; out->question.qclass = dnsclass;
          out->question.coverage = PRODUCT_DNS_QUERY_COMPLETE;
          prepare_chain (record, out);
          if (out->question.flags & 0x0200) out->question.coverage = PRODUCT_DNS_COPY_GAP;
        }
      else out->question.coverage = PRODUCT_DNS_UNSUPPORTED;
    }
  ares_dns_record_destroy (record);
  size_t unreleased = 0;
  out->question.codec_peak_bytes = product_cares_memory_end (&unreleased);
  if (unreleased) out->question.coverage = PRODUCT_DNS_MALFORMED;
}

void product_dns_generated_reply (const product_dns_proxy_callbacks_t *callbacks, void *context,
  product_dns_proxy_event_t *event)
{
  event->output_bytes = 0;
  if (event->result == PRODUCT_DNS_PROXY_NO_REPLY_IDENTITY)
    {
      if (callbacks->abandon) callbacks->abandon (context, event);
      if (callbacks->observe) callbacks->observe (context, event);
      return;
    }
  event->delivery = 2; /* an attempted local response, until graph acceptance */
  if (product_cares_memory_begin (PRODUCT_DNS_CODEC_BYTES))
    {
      if (callbacks->abandon) callbacks->abandon (context, event);
      if (callbacks->observe) callbacks->observe (context, event);
      return;
    }
  ares_dns_record_t *record = NULL;
  unsigned char *answer = NULL;
  size_t length = 0;
  uint8_t encoded[PRODUCT_DNS_PROXY_REPLY_BYTES];
  ares_status_t status = ares_dns_record_create (&record, event->query.id,
    ARES_FLAG_QR | ARES_FLAG_RA | (event->truncated ? ARES_FLAG_TC : 0)
      | ((event->query.flags & 0x0100) ? ARES_FLAG_RD : 0)
      | ((event->query.flags & 0x0010) ? ARES_FLAG_CD : 0),
    ARES_OPCODE_QUERY, event->rcode);
  if (status == ARES_SUCCESS && event->query.name_length)
    status = ares_dns_record_query_add (record,
      strcmp (event->query.name, ".") ? event->query.name : "",
      event->query.qtype, event->query.qclass);
  if (status == ARES_SUCCESS && event->query.edns_present)
    {
      ares_dns_rr_t *opt = NULL;
      status = ares_dns_record_rr_add (&opt, record, ARES_SECTION_ADDITIONAL, "", ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0);
      if (status == ARES_SUCCESS)
        status = ares_dns_rr_set_u16 (opt, ARES_RR_OPT_UDP_SIZE, event->client_capacity);
      if (status == ARES_SUCCESS)
        status = ares_dns_rr_set_u16 (opt, ARES_RR_OPT_FLAGS, event->query.edns_flags & 0x8000);
    }
  if (status == ARES_SUCCESS) status = ares_dns_write (record, &answer, &length);
  if (status == ARES_SUCCESS)
    {
      /* The narrow codec deliberately rejects unknown opcodes. NOTIMP must
       * nevertheless echo all four original opcode bits in its DNS header. */
      answer[2] = (answer[2] & ~0x78U) | ((event->query.flags >> 8) & 0x78U);
      if (length > sizeof (encoded)) status = ARES_ENOMEM;
      else memcpy (encoded, answer, length);
    }
  ares_free_string (answer); ares_dns_record_destroy (record);
  size_t unreleased = 0; (void) product_cares_memory_end (&unreleased);
  if (status == ARES_SUCCESS && !unreleased)
    {
      event->output_bytes = length;
      event->delivery = callbacks->reply (context, event, encoded, length) == PRODUCT_DNS_REPLY_ACCEPTED ? 1 : 2;
    }
  if (event->delivery != 1 && callbacks->abandon) callbacks->abandon (context, event);
  if (callbacks->observe) callbacks->observe (context, event);
}
