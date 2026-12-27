extern u16 sakamoto_test_message_id_base;
static u16
setup_message_id_table (void)
{
  (void) vl_api_product_core_sni_query_t_handler;
  (void) vl_api_product_core_observation_query_t_handler;
  (void) vl_api_product_core_flow_query_t_handler;
  (void) vl_api_product_core_status_t_handler;
  (void) vl_api_product_core_diagnostics_t_handler;
  (void) vl_api_product_core_skimg2_publish_t_handler;
  (void) vl_api_product_core_skimg2_clear_t_handler;
  (void) vl_api_product_core_dns_config_t_handler;
  (void) vl_api_product_core_network_publish_t_handler;
  (void) vl_api_product_core_root_stop_t_handler;
  (void) vl_api_product_core_ct_fastpath_config_t_handler;
  (void) vl_api_product_core_subject_map_publish_t_handler;
  (void) vl_api_product_core_fail_closed_config_t_handler;
  return sakamoto_test_message_id_base;
}
