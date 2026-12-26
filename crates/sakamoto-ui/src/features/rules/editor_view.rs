//! Structured V3 rule editor subview (`RuleDocumentV2` / `PolicyRuleV2`),
//! responsive across Android ~360dp portrait touchscreens and Linux desktops.

use super::form::{normalize_lan_subject_input, QuotaUnit, RateUnit, RuleForm};
use super::protocols::{filter_l7_protocols, L7ProtocolGroup};
use super::Store;
use super::{ACTION_ALLOW, ACTION_DROP, NETWORK_ANY};
use crate::app::Coordinator;
use crate::shared::formatting::valid_uid;
use crate::shared::widgets::{
    badge, card, chip_button, primary_button, secondary_button, styled_input, BadgeTone,
};
use nsh_base::{switch, theme};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{RuleDirectionV2, TransportProtocolV2};

pub(super) fn app_subject_picker_chips(
    app: Coordinator,
    filter_sig: Signal<String>,
    selected_subject_fn: impl Fn() -> String + Copy + 'static,
    on_select: impl Fn(String) + Copy + 'static,
) -> impl IntoElement {
    let matches = computed(move || {
        let q = filter_sig.get();
        app.matching_apps(&q, 12)
    });

    view()
        .gap_2()
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    styled_input(
                        move || filter_sig.get(),
                        "搜索应用名 / 包名 / 服务 / Subject 快捷填入",
                        move |v: &str| filter_sig.set(v.to_owned()),
                    )
                    .flex_1(),
                )
                .child(
                    text(move || format!("已索引 {} 项", app.apps_total_count()))
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(when(
            move || app.apps_error().is_some(),
            move || {
                text(move || {
                    format!(
                        "应用目录暂不可用（可直接输入规范 Subject 或 UID）: {}",
                        app.apps_error().unwrap_or_default()
                    )
                })
                .text_xs()
                .text_color(move || theme().muted_foreground)
            },
        ))
        .child(
            view().flex_row().flex_wrap().gap_2().child(each(
                move || matches.get(),
                |item| {
                    format!(
                        "{}:{}:{}:{}",
                        item.subject,
                        item.uid,
                        item.label,
                        item.package.as_deref().unwrap_or("")
                    )
                },
                move |item_sig, _| {
                    let item = item_sig.get_untracked();
                    let subject_str = item.subject.clone();
                    let subject_for_cmp = subject_str.clone();
                    let uid_opt = valid_uid(Some(item.uid));
                    let fallback = item.package.as_deref().unwrap_or(item.subject.as_str());
                    let display_name = if !item.label.trim().is_empty() && item.label.trim() != fallback {
                        item.label.trim().to_string()
                    } else {
                        fallback.to_string()
                    };
                    let chip_label = match uid_opt {
                        Some(uid)
                            if !display_name.eq_ignore_ascii_case(&format!("uid {uid}"))
                                && display_name != uid.to_string() =>
                        {
                            format!("{display_name} ({uid})")
                        }
                        _ if display_name != item.subject => {
                            format!("{display_name} ({})", item.subject)
                        }
                        _ => display_name,
                    };
                    let selected_subject = subject_str.clone();
                    let is_selected = computed(move || {
                        let cur = selected_subject_fn();
                        let trimmed = cur.trim();
                        trimmed.eq_ignore_ascii_case(&subject_for_cmp)
                            || uid_opt.is_some_and(|u| trimmed == u.to_string())
                    });
                    chip_button(
                        chip_label,
                        move || is_selected.get(),
                        move || on_select(selected_subject.clone()),
                    )
                },
            )),
        )
}

fn section_heading(title: &'static str) -> impl IntoElement {
    text(title)
        .text_xs()
        .font_weight(FontWeight::BOLD)
        .text_color(move || theme().foreground)
}

pub(super) fn rule_editor_card(store: Store, app: Coordinator) -> impl IntoElement {
    let available_domain_lists = computed(move || {
        store.rules.with(|r| match r {
            Some(snap) => snap
                .document_v2
                .domain_lists
                .iter()
                .map(|l| (l.name.clone(), l.entries.len()))
                .collect::<Vec<_>>(),
            None => Vec::new(),
        })
    });
    let available_ip_lists = computed(move || {
        store.rules.with(|r| match r {
            Some(snap) => snap
                .document_v2
                .ip_lists
                .iter()
                .map(|l| (l.name.clone(), l.entries.len()))
                .collect::<Vec<_>>(),
            None => Vec::new(),
        })
    });
    let forward_enabled = computed(move || {
        store
            .rules
            .with(|r| r.as_ref().is_some_and(|s| s.forward_protection_enabled))
    });

    card()
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    text(move || match store.editor_index.get() {
                        Some(idx) => format!("编辑 V3 规则 #{idx}"),
                        None => "新增 V3 规则".to_string(),
                    })
                    .text_base()
                    .font_weight(FontWeight::BOLD)
                    .text_color(move || theme().foreground),
                )
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text("启用规则")
                                .text_xs()
                                .text_color(move || theme().muted_foreground),
                        )
                        .child(
                            switch()
                                .checked(move || store.form.with(|f| f.enabled))
                                .on_change(move |v: &bool| store.form.update(|f| f.enabled = *v))
                                .accessibility_label("启用规则")
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .track_class(
                                    "w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5",
                                )
                                .thumb_class(
                                    "w-5 h-5 rounded-full bg-background checked:translate-x-4",
                                ),
                        ),
                ),
        )
        // Name & priority
        .child(styled_input(
            move || store.form.with(|f| f.name.clone()),
            "规则名称（必填，如 拦截广告端口）",
            move |v: &str| {
                store.form.update(|f| f.name = v.to_owned());
            },
        ))
        // Action & Observe mode (kept above Subject selector so Android small-screen
        // downward-scroll flows reach Action -> Transport -> Direction -> Network -> Subject -> Port monotonically).
        .child(section_heading("动作与观察模式"))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "拒绝 (REJECT)",
                    move || {
                        store
                            .form
                            .with(|f| f.action == ACTION_DROP && f.reject_action)
                    },
                    move || {
                        store.form.update(|f| {
                            f.action = ACTION_DROP;
                            f.reject_action = true;
                        });
                    },
                ))
                .child(chip_button(
                    "拦截 (DROP)",
                    move || {
                        store
                            .form
                            .with(|f| f.action == ACTION_DROP && !f.reject_action)
                    },
                    move || {
                        store.form.update(|f| {
                            f.action = ACTION_DROP;
                            f.reject_action = false;
                        });
                    },
                ))
                .child(chip_button(
                    "允许 (ALLOW)",
                    move || store.form.with(|f| f.action == ACTION_ALLOW),
                    move || {
                        store.form.update(|f| {
                            f.action = ACTION_ALLOW;
                            f.reject_action = false;
                        });
                    },
                ))
                .child(chip_button(
                    "仅观察不拦截 (Observe)",
                    move || store.form.with(|f| f.shadow_mode),
                    move || {
                        store.form.update(|f| {
                            f.shadow_mode = !f.shadow_mode;
                        });
                    },
                )),
        )
        // Direction, Transport & Network Context
        .child(section_heading("方向、传输层与网络环境"))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "任意传输层",
                    move || store.form.with(|f| f.transport_v2 == TransportProtocolV2::Any),
                    move || store.form.update(|f| f.set_transport_v2(TransportProtocolV2::Any)),
                ))
                .child(chip_button(
                    "TCP",
                    move || store.form.with(|f| f.transport_v2 == TransportProtocolV2::Tcp),
                    move || store.form.update(|f| f.set_transport_v2(TransportProtocolV2::Tcp)),
                ))
                .child(chip_button(
                    "UDP",
                    move || store.form.with(|f| f.transport_v2 == TransportProtocolV2::Udp),
                    move || store.form.update(|f| f.set_transport_v2(TransportProtocolV2::Udp)),
                ))
                .child(chip_button(
                    "ICMP",
                    move || store.form.with(|f| f.transport_v2 == TransportProtocolV2::Icmp),
                    move || store.form.update(|f| f.set_transport_v2(TransportProtocolV2::Icmp)),
                ))
                .child(chip_button(
                    "ICMPv6",
                    move || store.form.with(|f| f.transport_v2 == TransportProtocolV2::Icmpv6),
                    move || store.form.update(|f| f.set_transport_v2(TransportProtocolV2::Icmpv6)),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "出站",
                    move || store.form.with(|f| f.direction_v2 == RuleDirectionV2::Outbound),
                    move || store.form.update(|f| f.set_direction_v2(RuleDirectionV2::Outbound)),
                ))
                .child(chip_button(
                    "入站",
                    move || store.form.with(|f| f.direction_v2 == RuleDirectionV2::Inbound),
                    move || store.form.update(|f| f.set_direction_v2(RuleDirectionV2::Inbound)),
                ))
                .child(chip_button(
                    "转发 (Forward)",
                    move || store.form.with(|f| f.direction_v2 == RuleDirectionV2::Forward),
                    move || store.form.update(|f| f.set_direction_v2(RuleDirectionV2::Forward)),
                ))
                .child(chip_button(
                    "不限方向",
                    move || store.form.with(|f| f.direction_v2 == RuleDirectionV2::Any),
                    move || store.form.update(|f| f.set_direction_v2(RuleDirectionV2::Any)),
                )),
        )
        .child(when(
            move || {
                store.form.with(|f| f.direction_v2 == RuleDirectionV2::Forward)
                    && !forward_enabled.get()
            },
            move || {
                view()
                    .p_2()
                    .rounded(move || theme().radius)
                    .border_1()
                    .border_color(move || theme().muted_foreground)
                    .bg(move || theme().background)
                    .child(
                        text("提示：当前未开启热点/网关转发防护，可在设置页开启后生效。")
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(move || theme().foreground),
                    )
            },
        ))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "全部网络",
                    move || store.form.with(|f| f.network_context == NETWORK_ANY),
                    move || store.form.update(|f| f.network_context = NETWORK_ANY),
                ))
                .child(chip_button(
                    "Wi-Fi",
                    move || store.form.with(|f| f.network_context == 1),
                    move || store.form.update(|f| f.network_context = 1),
                ))
                .child(chip_button(
                    "移动数据",
                    move || store.form.with(|f| f.network_context == 2),
                    move || store.form.update(|f| f.network_context = 2),
                ))
                .child(chip_button(
                    "VPN",
                    move || store.form.with(|f| f.network_context == 4),
                    move || store.form.update(|f| f.network_context = 4),
                )),
        )
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "不限 IPv4/IPv6",
                    move || store.form.with(|f| f.explicit_family.is_none()),
                    move || store.form.update(|f| f.explicit_family = None),
                ))
                .child(chip_button(
                    "仅 IPv4",
                    move || {
                        store.form.with(|f| {
                            f.explicit_family
                                == Some(sakamoto_control_ipc::rule_model::IpFamily::V4)
                        })
                    },
                    move || {
                        store.form.update(|f| {
                            f.explicit_family =
                                Some(sakamoto_control_ipc::rule_model::IpFamily::V4)
                        })
                    },
                ))
                .child(chip_button(
                    "仅 IPv6",
                    move || {
                        store.form.with(|f| {
                            f.explicit_family
                                == Some(sakamoto_control_ipc::rule_model::IpFamily::V6)
                        })
                    },
                    move || {
                        store.form.update(|f| {
                            f.explicit_family =
                                Some(sakamoto_control_ipc::rule_model::IpFamily::V6)
                        })
                    },
                )),
        )
        // Subject selector section
        .child(subject_selector_section(store, app))
        // IP / CIDR & Ports
        .child(section_heading("目标 / 源 IP (CIDR) 与端口"))
        .child(styled_input(
            move || store.form.with(|f| f.dst_cidr.clone()),
            "目标 IP 或 CIDR（如 * 或 93.184.216.34/32）",
            move |v: &str| {
                store.form.update(|f| f.dst_cidr = v.to_owned());
            },
        ))
        .child(styled_input(
            move || store.form.with(|f| f.src_cidr.clone()),
            "源 IP 或 CIDR（可选，默认 *，支持逗号分隔多个 CIDR）",
            move |v: &str| {
                store.form.update(|f| f.src_cidr = v.to_owned());
            },
        ))
        .child(when(
            move || available_ip_lists.with(|v| !v.is_empty()),
            move || {
                view()
                    .gap_2()
                    .child(
                        view()
                            .gap_1()
                            .child(
                                text("引用文档内命名 IP 列表（目的地址）:")
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(view().flex_row().flex_wrap().gap_2().child(each(
                                move || available_ip_lists.get(),
                                |(name, count)| format!("dst:{name}:{count}"),
                                move |item_sig, _| {
                                    let (name, count) = item_sig.get_untracked();
                                    let name_for_sel = name.clone();
                                    let name_for_tap = name.clone();
                                    let is_selected = computed(move || {
                                        store
                                            .form
                                            .with(|f| f.dst_ip_list_names.iter().any(|n| n == &name_for_sel))
                                    });
                                    chip_button(
                                        format!("{name} ({count})"),
                                        move || is_selected.get(),
                                        move || {
                                            store
                                                .form
                                                .update(|f| f.toggle_dst_ip_list_name(&name_for_tap))
                                        },
                                    )
                                },
                            ))),
                    )
                    .child(
                        view()
                            .gap_1()
                            .child(
                                text("引用文档内命名 IP 列表（源地址）:")
                                    .text_xs()
                                    .text_color(move || theme().muted_foreground),
                            )
                            .child(view().flex_row().flex_wrap().gap_2().child(each(
                                move || available_ip_lists.get(),
                                |(name, count)| format!("src:{name}:{count}"),
                                move |item_sig, _| {
                                    let (name, count) = item_sig.get_untracked();
                                    let name_for_sel = name.clone();
                                    let name_for_tap = name.clone();
                                    let is_selected = computed(move || {
                                        store
                                            .form
                                            .with(|f| f.src_ip_list_names.iter().any(|n| n == &name_for_sel))
                                    });
                                    chip_button(
                                        format!("{name} ({count})"),
                                        move || is_selected.get(),
                                        move || {
                                            store
                                                .form
                                                .update(|f| f.toggle_src_ip_list_name(&name_for_tap))
                                        },
                                    )
                                },
                            ))),
                    )
            },
        ))
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(
                    styled_input(
                        move || store.form.with(|f| f.dport_text.clone()),
                        "目标端口（如 443 或 80, 8000-8080）",
                        move |v: &str| {
                            store.form.update(|f| f.dport_text = v.to_owned());
                        },
                    )
                    .flex_1(),
                )
                .child(
                    styled_input(
                        move || store.form.with(|f| f.sport_text.clone()),
                        "源端口（可选，如 1024-65535）",
                        move |v: &str| {
                            store.form.update(|f| f.sport_text = v.to_owned());
                        },
                    )
                    .flex_1(),
                )
                .child(
                    styled_input(
                        move || store.form.with(|f| f.priority_text.clone()),
                        "优先级（默认 100，越小越优先）",
                        move |v: &str| {
                            store.form.update(|f| f.priority_text = v.to_owned());
                        },
                    )
                    .flex_1(),
                ),
        )
        // Domain & SNI conditions
        .child(section_heading("域名条件与无 SNI 匹配"))
        .child(
            styled_input(
                move || store.form.with(|f| f.domains_text.clone()),
                "域名模式（每行或逗号分隔，如 example.com 或 *.tracker.net）",
                move |v: &str| store.form.update(|f| f.domains_text = v.to_owned()),
            )
            .multiline(true)
            .min_h(px(64.0)),
        )
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    text("无明文 SNI / 直连 IP (sni_absent)")
                        .text_xs()
                        .text_color(move || theme().foreground),
                )
                .child(
                    switch()
                        .checked(move || store.form.with(|f| f.sni_absent))
                        .on_change(move |v: &bool| store.form.update(|f| f.sni_absent = *v))
                        .accessibility_label("无明文 SNI / 直连 IP")
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .track_class("w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5")
                        .thumb_class("w-5 h-5 rounded-full bg-background checked:translate-x-4"),
                ),
        )
        .child(when(
            move || available_domain_lists.with(|v| !v.is_empty()),
            move || {
                view()
                    .gap_1()
                    .child(
                        text("引用文档内命名域名列表 (domain_lists):")
                            .text_xs()
                            .text_color(move || theme().muted_foreground),
                    )
                    .child(view().flex_row().flex_wrap().gap_2().child(each(
                        move || available_domain_lists.get(),
                        |(name, count)| format!("dom:{name}:{count}"),
                        move |item_sig, _| {
                            let (name, count) = item_sig.get_untracked();
                            let name_for_sel = name.clone();
                            let name_for_tap = name.clone();
                            let is_selected = computed(move || {
                                store
                                    .form
                                    .with(|f| f.domain_list_names.iter().any(|n| n == &name_for_sel))
                            });
                            chip_button(
                                format!("{name} ({count})"),
                                move || is_selected.get(),
                                move || {
                                    store
                                        .form
                                        .update(|f| f.toggle_domain_list_name(&name_for_tap))
                                },
                            )
                        },
                    )))
            },
        ))
        // L7 Application Protocols & Encrypted Signals (43 + 3)
        .child(l7_protocols_section(store))
        // Resource Scope collapsible section
        .child(resource_scope_section(store))
        // Submit / Cancel buttons
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(primary_button(
                    "保存规则",
                    move || store.rules_busy.get(),
                    move || store.submit_rule_editor(app),
                ))
                .child(secondary_button(
                    "取消编辑",
                    move || false,
                    move || store.close_rule_editor(),
                )),
        )
}

fn subject_selector_section(store: Store, app: Coordinator) -> impl IntoElement {
    view()
        .p_3()
        .gap_2()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().background)
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(section_heading("主体选择 (Application Subject)"))
                .child(chip_button(
                    "全部本机应用 / 不限主体",
                    move || store.form.with(|f| f.uid_text.trim().is_empty() || f.uid_text.trim() == "*"),
                    move || store.form.update(|f| f.uid_text.clear()),
                )),
        )
        .child(app_subject_picker_chips(
            app,
            store.editor_app_filter,
            move || store.form.with(|f| f.uid_text.clone()),
            move |subj| store.form.update(|f| f.uid_text = subj),
        ))
        .child(
            view()
                .flex_row()
                .items_center()
                .gap_2()
                .child(
                    styled_input(
                        move || store.editor_lan_draft.get(),
                        "局域网设备 IP 或子网 CIDR（如 192.168.43.10 或 192.168.43.0/24）",
                        move |v: &str| store.editor_lan_draft.set(v.to_owned()),
                    )
                    .flex_1(),
                )
                .child(secondary_button(
                    "设为转发设备",
                    move || false,
                    move || {
                        let raw = store.editor_lan_draft.get_untracked();
                        match normalize_lan_subject_input(&raw) {
                            Ok(canonical) => {
                                store.form.update(|f| {
                                    f.uid_text = canonical;
                                    f.set_direction_v2(RuleDirectionV2::Forward);
                                });
                                store.rules_error.set(None);
                            }
                            Err(msg) => {
                                store.rules_feedback.set(Some(msg));
                            }
                        }
                    },
                )),
        )
        .child(styled_input(
            move || store.form.with(|f| f.uid_text.clone()),
            "应用 UID 或规范 Subject（留空=全部本机应用；支持 android.app:* / linux.app:* / linux.svc:* / device.ip:* / subnet:*）",
            move |v: &str| store.form.update(|f| f.uid_text = v.to_owned()),
        ))
        .child(
            text(move || {
                let raw = store.form.with(|f| f.uid_text.clone());
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed == "*" {
                    "当前主体：全部本机应用（不限主体）".to_string()
                } else {
                    format!("当前主体：{}", app.subject_display_inline(Some(trimmed), None))
                }
            })
            .text_xs()
            .text_color(move || theme().muted_foreground),
        )
}

fn l7_protocols_section(store: Store) -> impl IntoElement {
    let options = computed(move || {
        let group = store.editor_l7_group.get();
        let search = store.editor_l7_filter.get();
        filter_l7_protocols(group, &search)
    });

    view()
        .p_3()
        .gap_2()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().background)
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(section_heading("L7 应用协议与加密信号 (43 + 3)"))
                .child(
                    view()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(
                            text(move || {
                                let n = store.form.with(|f| f.l7_protocols.len());
                                if n == 0 {
                                    "未限制 L7 协议".to_string()
                                } else {
                                    format!("已选 {n} 项协议")
                                }
                            })
                            .text_xs()
                            .text_color(move || theme().primary),
                        )
                        .child(when(
                            move || store.form.with(|f| !f.l7_protocols.is_empty()),
                            move || {
                                secondary_button(
                                    "清空已选",
                                    move || false,
                                    move || store.form.update(|f| f.l7_protocols.clear()),
                                )
                            },
                        )),
                ),
        )
        // Encrypted / extension signal toggles (ECH, QUIC v2, gRPC)
        .child(
            view()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .child(chip_button(
                    "仅匹配 ECH 加密握手 (ech_only)",
                    move || store.form.with(|f| f.ech_only),
                    move || store.form.update(|f| f.ech_only = !f.ech_only),
                ))
                .child(chip_button(
                    "QUIC v2 (quic_v2)",
                    move || store.form.with(|f| f.quic_v2),
                    move || store.form.update(|f| f.quic_v2 = !f.quic_v2),
                ))
                .child(chip_button(
                    "gRPC (grpc)",
                    move || store.form.with(|f| f.grpc),
                    move || store.form.update(|f| f.grpc = !f.grpc),
                )),
        )
        // Search & group tabs for all 43 SVI protocols
        .child(styled_input(
            move || store.editor_l7_filter.get(),
            "搜索全部 43 项 SVI L7 协议（如 tls / quic / wireguard / ssh / postgres）",
            move |v: &str| store.editor_l7_filter.set(v.to_owned()),
        ))
        .child(
            view().flex_row().flex_wrap().gap_2().children(
                L7ProtocolGroup::ALL_TABS.iter().copied().map(|group| {
                    chip_button(
                        group.label(),
                        move || store.editor_l7_group.get() == group,
                        move || store.editor_l7_group.set(group),
                    )
                }),
            ),
        )
        .child(
            view().flex_row().flex_wrap().gap_1().child(each(
                move || options.get(),
                |opt| opt.key,
                move |opt_sig, _| {
                    let opt = opt_sig.get_untracked();
                    let key_for_sel = opt.key;
                    let key_for_tap = opt.key;
                    chip_button(
                        opt.label,
                        move || store.form.with(|f| f.l7_protocols.iter().any(|k| k == key_for_sel)),
                        move || store.form.update(|f| f.toggle_l7_protocol(key_for_tap)),
                    )
                },
            )),
        )
}

fn resource_scope_section(store: Store) -> impl IntoElement {
    view()
        .p_3()
        .gap_2()
        .rounded(move || theme().radius)
        .border_1()
        .border_color(move || theme().border)
        .bg(move || theme().background)
        .child(
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .child(section_heading("流量限速与配额 (Resource Scope)"))
                .child(when(
                    move || store.form.with(|f| f.scope_expanded),
                    move || {
                        secondary_button(
                            "收起限额面板",
                            move || false,
                            move || store.form.update(|f| f.scope_expanded = false),
                        )
                    },
                ))
                .child(when(
                    move || store.form.with(|f| !f.scope_expanded),
                    move || {
                        secondary_button(
                            "展开配置限速/配额",
                            move || false,
                            move || store.form.update(|f| f.scope_expanded = true),
                        )
                    },
                )),
        )
        .child(when(
            move || store.form.with(|f| f.scope_expanded),
            move || {
                view()
                    .gap_2()
                    .child(when(
                        move || store.form.with(|f| !f.scope_enabled && f.scope_named_id.is_some()),
                        move || {
                            view()
                                .gap_1()
                                .child(
                                    view()
                                        .flex_row()
                                        .items_center()
                                        .justify_between()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(badge(
                                            move || {
                                                store.form.with(|f| {
                                                    let id = f.scope_named_id.unwrap_or(0);
                                                    if f.scope_shared_ref_count >= 2 {
                                                        format!(
                                                            "共享配额组 #{id}（{} 条规则共用）",
                                                            f.scope_shared_ref_count
                                                        )
                                                    } else {
                                                        format!("保留命名配额组 #{id}")
                                                    }
                                                })
                                            },
                                            BadgeTone::Neutral,
                                        ))
                                        .child(secondary_button(
                                            "解除共享配额组并改为独立限额",
                                            move || false,
                                            move || {
                                                store
                                                    .form
                                                    .update(RuleForm::detach_shared_scope_to_inline)
                                            },
                                        )),
                                )
                                .child(when(
                                    move || store.form.with(|f| f.scope_shared_summary.is_some()),
                                    move || {
                                        text(move || {
                                            store.form.with(|f| {
                                                format!(
                                                    "当前共享配额参数: {}",
                                                    f.scope_shared_summary
                                                        .as_deref()
                                                        .unwrap_or("已配置限额")
                                                )
                                            })
                                        })
                                        .text_xs()
                                        .text_color(move || theme().muted_foreground)
                                    },
                                ))
                        },
                    ))
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                text("为此规则启用内联限速 / 流量配额 / 并发连接上限")
                                    .text_xs()
                                    .text_color(move || theme().foreground),
                            )
                            .child(
                                switch()
                                    .checked(move || store.form.with(|f| f.scope_enabled))
                                    .on_change(move |v: &bool| {
                                        store.form.update(|f| f.set_scope_enabled(*v))
                                    })
                                    .accessibility_label("启用流量限速与配额")
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .track_class(
                                        "w-10 h-6 rounded-full bg-input checked:bg-primary p-0.5",
                                    )
                                    .thumb_class(
                                        "w-5 h-5 rounded-full bg-background checked:translate-x-4",
                                    ),
                            ),
                    )
                    .child(when(
                        move || store.form.with(|f| f.scope_enabled),
                        move || {
                            view()
                                .gap_2()
                                // Rate limit + unit + optional burst
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            styled_input(
                                                move || store.form.with(|f| f.scope_rate_text.clone()),
                                                "限速数值（留空不限速）",
                                                move |v: &str| {
                                                    store.form.update(|f| f.scope_rate_text = v.to_owned())
                                                },
                                            )
                                            .flex_1(),
                                        )
                                        .child(chip_button(
                                            RateUnit::Kbps.label(),
                                            move || store.form.with(|f| f.scope_rate_unit == RateUnit::Kbps),
                                            move || store.form.update(|f| f.scope_rate_unit = RateUnit::Kbps),
                                        ))
                                        .child(chip_button(
                                            RateUnit::Mbps.label(),
                                            move || store.form.with(|f| f.scope_rate_unit == RateUnit::Mbps),
                                            move || store.form.update(|f| f.scope_rate_unit = RateUnit::Mbps),
                                        )),
                                )
                                .child(styled_input(
                                    move || store.form.with(|f| f.scope_burst_text.clone()),
                                    "突发窗口 KB（可选，留空默认 1 秒速率突发）",
                                    move |v: &str| {
                                        store.form.update(|f| f.scope_burst_text = v.to_owned())
                                    },
                                ))
                                // Quota + unit
                                .child(
                                    view()
                                        .flex_row()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            styled_input(
                                                move || store.form.with(|f| f.scope_quota_text.clone()),
                                                "累计流量配额（留空不限配额）",
                                                move |v: &str| {
                                                    store.form.update(|f| f.scope_quota_text = v.to_owned())
                                                },
                                            )
                                            .flex_1(),
                                        )
                                        .child(chip_button(
                                            QuotaUnit::Mb.label(),
                                            move || store.form.with(|f| f.scope_quota_unit == QuotaUnit::Mb),
                                            move || store.form.update(|f| f.scope_quota_unit = QuotaUnit::Mb),
                                        ))
                                        .child(chip_button(
                                            QuotaUnit::Gb.label(),
                                            move || store.form.with(|f| f.scope_quota_unit == QuotaUnit::Gb),
                                            move || store.form.update(|f| f.scope_quota_unit = QuotaUnit::Gb),
                                        )),
                                )
                                // Max concurrent connections
                                .child(styled_input(
                                    move || store.form.with(|f| f.scope_max_conns_text.clone()),
                                    "最大并发连接数（可选正整数，如 64）",
                                    move |v: &str| {
                                        store.form.update(|f| f.scope_max_conns_text = v.to_owned())
                                    },
                                ))
                        },
                    ))
            },
        ))
}
