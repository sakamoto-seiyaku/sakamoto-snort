---
status: accepted
---

# 单应用全序统一规则优先级与 VPP 配置所有权

为避免按网络栅栏、传输层与协议识别分阶段各自排序导致内部阶段隐式压倒用户意图，产品采用应用优先（Application-first）的单应用全序统一规则语义，同一主体下由显式优先级、排列顺序与稳定规则身份决定唯一赢家。持久化源配置与离线编译所有权已由 [ADR-0011](0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md) 演进修订为特权 Rust 控制面单一持有并离线编译不可变 `SKIMG002`（`.skimg`）与 `current.dns`（`SKDNS001`）发布给无状态 VPP 执行器，采用事务化“先内存校验与编译（transactional compile-before-commit）、再原子提交源配置与启动快照、最后在线发布”与单源配置原则：编译或校验失败绝不提交污染磁盘，保留上一版 `saved_revision` 与旧有效镜像继续生效，防止非法配置导致守护进程重启自锁；具体故障与并发修订语义见 [T01 规则配置契约](../interfaces/T01_RULE_CONFIGURATION.md)。
