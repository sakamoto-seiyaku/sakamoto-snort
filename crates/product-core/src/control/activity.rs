//! Map history projections to the v1 protocol without an IPC dependency in Store.
use sakamoto_control_ipc as ipc;
use sakamoto_product_observation::activity as history;

// Store's 100-row serialization regression budget must fit in 1/16 of a frame.
const _: () = assert!(history::ACTIVITY_PAGE_TEST_BUDGET <= ipc::MAX_FRAME_BYTES / 16);
const _: () = assert!(history::MAX_ACTIVITY_PAGE_LIMIT == ipc::MAX_ACTIVITY_PAGE_LIMIT);
const _: () = assert!(history::DEFAULT_ACTIVITY_PAGE_LIMIT == ipc::DEFAULT_ACTIVITY_PAGE_LIMIT);

pub(crate) fn query(params: &ipc::ActivityPageParams) -> history::ActivityPageParams {
    history::ActivityPageParams {
        kind: match params.kind {
            ipc::ActivityKind::Connections => history::ActivityKind::Connections,
            ipc::ActivityKind::Dns => history::ActivityKind::Dns,
        },
        keyword: params.keyword.clone(),
        subject: params.subject.clone(),
        l7_protocol: params.l7_protocol.clone(),
        offset: params.offset,
        limit: params.limit,
    }
}

fn kind(value: history::ActivityKind) -> ipc::ActivityKind {
    match value {
        history::ActivityKind::Connections => ipc::ActivityKind::Connections,
        history::ActivityKind::Dns => ipc::ActivityKind::Dns,
    }
}

pub(crate) fn response(page: history::ActivityPageResponse) -> ipc::ActivityPageResponse {
    ipc::ActivityPageResponse {
        schema: page.schema,
        source: page.source,
        kind: kind(page.kind),
        keyword: page.keyword,
        offset: page.offset,
        limit: page.limit,
        total: page.total,
        has_more: page.has_more,
        error: page.error,
        items: page
            .items
            .into_iter()
            .map(|item| ipc::ActivityItem {
                kind: kind(item.kind),
                id: item.id,
                timestamp_us: item.timestamp_us,
                uid: item.uid,
                subject: item.subject,
                subject_id: item.subject_id,
                raw_uid: item.raw_uid,
                network: item.network,
                family: item.family,
                protocol: item.protocol,
                direction: item.direction,
                src_ip: item.src_ip,
                src_port: item.src_port,
                dst_ip: item.dst_ip,
                dst_port: item.dst_port,
                domain: item.domain,
                qtype: item.qtype,
                rcode: item.rcode,
                action: item.action,
                rule_name: item.rule_name,
                l7_protocols: item.l7_protocols,
                ech_seen: item.ech_seen,
                quic_v2_seen: item.quic_v2_seen,
                grpc_seen: item.grpc_seen,
                scope_id: item.scope_id,
                scope_drop_reason: item.scope_drop_reason,
                packets: item.packets,
                bytes: item.bytes,
                ct_fastpath: item.ct_fastpath,
            })
            .collect(),
    }
}
