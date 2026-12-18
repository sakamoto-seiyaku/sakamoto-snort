use sakamoto_control_ipc::ActivityPageParams;
use sakamoto_product_core_lib::control::query_saved_activity_page;

#[test]
fn missing_store_returns_an_unavailable_empty_activity_page() {
    let root = std::env::temp_dir().join(format!("sakamoto-saved-activity-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let missing = root.join("does-not-exist.json");
    let empty = query_saved_activity_page(&missing, &ActivityPageParams::default()).unwrap();

    assert_eq!(empty["source"], "unavailable");
    assert_eq!(empty["total"], 0);
    assert_eq!(empty["items"].as_array().unwrap().len(), 0);
    std::fs::remove_dir(root).unwrap();
}
