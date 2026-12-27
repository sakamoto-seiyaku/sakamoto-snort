//! Shared command-line client; the Android binary links no Product Core or VPP code.
use crate::{
    ActivityKind, ActivityPageParams, AppsCatalogParams, ClientError, ControlClient,
    NetworkContext, RuntimeProfile, Timeouts, MAX_FRAME_BYTES,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::io::{self, Read};
use std::time::Duration;

pub const USAGE: &str = "control --socket PATH [--timeout-ms N] METHOD [ARGUMENTS]\n    ping | status | start [root|vpn|linux_host] | stop | pause | resume\n    rules-export | rules-import REVISION JSON_FILE | rules-clear REVISION\n    rules-set-dns REVISION (off|IP [PORT]) | rules-set-dns-spec REVISION JSON_FILE\n    rules-set-network-gate REVISION UID (wifi|mobile|vpn) (block|allow)\n    observations [CURSOR] | activity-page [connections|dns] [LIMIT]\n    apps [refresh] [KEYWORD]";

pub fn run(args: impl IntoIterator<Item = String>) -> i32 {
    match run_command(args.into_iter().collect()) {
        Ok((value, rejected)) => {
            println!("{value}");
            i32::from(rejected)
        }
        Err(CliError::Client(error)) => {
            let (kind, code, message) = match error {
                ClientError::Remote { code, message } => ("remote", code, message),
                ClientError::Protocol(message) => ("protocol", "protocol_error".into(), message),
                ClientError::Transport(error) => {
                    ("transport", "transport_error".into(), error.to_string())
                }
            };
            println!(
                "{}",
                json!({"error":{"kind":kind,"code":code,"message":message}})
            );
            1
        }
        Err(CliError::Arguments) => {
            eprintln!("{USAGE}");
            2
        }
    }
}

enum CliError {
    Arguments,
    Client(ClientError),
}

impl From<ClientError> for CliError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

fn number<T: std::str::FromStr>(input: &str) -> Result<T, CliError> {
    input.parse().map_err(|_| CliError::Arguments)
}

fn value(result: impl Serialize) -> Result<(Value, bool), CliError> {
    reply_value(result, false)
}

fn reply_value(result: impl Serialize, rejected: bool) -> Result<(Value, bool), CliError> {
    let json = serde_json::to_value(result)
        .map_err(|error| ClientError::Protocol(error.to_string()))?;
    Ok((json, rejected))
}

fn run_command(args: Vec<String>) -> Result<(Value, bool), CliError> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let ["--socket", path, args @ ..] = args.as_slice() else {
        return Err(CliError::Arguments);
    };
    let (client, args) = if let ["--timeout-ms", ms, args @ ..] = args {
        let timeout = Duration::from_millis(number(ms)?);
        if timeout.is_zero() {
            return Err(CliError::Arguments);
        }
        (
            ControlClient::with_timeouts(
                *path,
                Timeouts {
                    connect: timeout,
                    read: timeout,
                    write: timeout,
                },
            ),
            args,
        )
    } else {
        (ControlClient::new(*path), args)
    };
    match args {
        ["ping"] => value(client.ping()?),
        ["status"] => value(client.status()?),
        ["start"] => value(client.start(None)?),
        ["start", profile] => {
            let profile = match *profile {
                "root" => RuntimeProfile::Root,
                "vpn" => RuntimeProfile::Vpn,
                "linux_host" => RuntimeProfile::LinuxHost,
                _ => return Err(CliError::Arguments),
            };
            value(client.start(Some(profile))?)
        }
        ["stop"] => value(client.stop()?),
        ["pause"] => value(client.pause()?),
        ["resume"] => value(client.resume()?),
        ["rules-export"] => {
            let reply = client.rules_export_reply()?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["rules-import", revision, path] => {
            let mut input = Vec::new();
            let load = |error: io::Error| ClientError::Transport(error);
            std::fs::File::open(path)
                .map_err(load)?
                .take(MAX_FRAME_BYTES as u64 + 1)
                .read_to_end(&mut input)
                .map_err(load)?;
            if input.len() > MAX_FRAME_BYTES {
                return Err(CliError::Arguments);
            }
            let document = serde_json::from_slice(&input)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            let reply = client.rules_import_value_reply(number(revision)?, document)?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["rules-clear", revision] => {
            let reply = client.rules_clear_reply(number(revision)?)?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["rules-set-dns", revision, "off"] => {
            let reply = client.rules_set_dns_reply(number(revision)?, false, None, None)?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["rules-set-dns", revision, ip, port @ ..] if port.len() <= 1 => {
            let reply = client.rules_set_dns_reply(
                number(revision)?,
                true,
                Some((*ip).into()),
                port.first().map(|n| number(n)).transpose()?,
            )?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["rules-set-dns-spec", revision, file] => {
            let mut input = Vec::new();
            let load = |error: io::Error| ClientError::Transport(error);
            std::fs::File::open(file)
                .map_err(load)?
                .take(MAX_FRAME_BYTES as u64 + 1)
                .read_to_end(&mut input)
                .map_err(load)?;
            if input.len() > MAX_FRAME_BYTES {
                return Err(CliError::Arguments);
            }
            let spec: crate::DnsConfigSpec =
                serde_json::from_slice(&input).map_err(|e| ClientError::Protocol(e.to_string()))?;
            let reply = client.rules_set_dns_spec_reply(number(revision)?, spec)?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["rules-set-network-gate", revision, uid, context, action] => {
            let context = match *context {
                "wifi" => NetworkContext::Wifi,
                "mobile" => NetworkContext::Mobile,
                "vpn" => NetworkContext::Vpn,
                _ => return Err(CliError::Arguments),
            };
            let blocked = match *action {
                "block" => true,
                "allow" => false,
                _ => return Err(CliError::Arguments),
            };
            let subject = if let Ok(uid_num) = uid.parse::<u32>() {
                crate::TargetPlatform::current().uid_subject(uid_num)
            } else {
                (*uid).to_string()
            };
            let reply = client.rules_set_network_gate_reply(
                number(revision)?,
                subject,
                context,
                blocked,
            )?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["rules-set-fail-closed", revision, mode] => {
            let enabled = match *mode {
                "on" | "true" | "1" => true,
                "off" | "false" | "0" => false,
                _ => return Err(CliError::Arguments),
            };
            let reply =
                client.rules_set_over_budget_fail_closed_reply(number(revision)?, enabled)?;
            let rejected = reply.is_rejected();
            reply_value(reply, rejected)
        }
        ["observations"] => Ok((client.observations(0)?, false)),
        ["observations", cursor] => Ok((client.observations(number(cursor)?)?, false)),
        ["activity-page"] => value(client.activity_page(ActivityPageParams::default())?),
        ["activity-page", arg] => {
            let params = match *arg {
                "connections" => ActivityPageParams {
                    kind: ActivityKind::Connections,
                    ..ActivityPageParams::default()
                },
                "dns" => ActivityPageParams {
                    kind: ActivityKind::Dns,
                    ..ActivityPageParams::default()
                },
                limit => ActivityPageParams {
                    limit: number(limit)?,
                    ..ActivityPageParams::default()
                },
            };
            value(client.activity_page(params)?)
        }
        ["activity-page", kind, limit] => {
            let kind = match *kind {
                "connections" => ActivityKind::Connections,
                "dns" => ActivityKind::Dns,
                _ => return Err(CliError::Arguments),
            };
            value(client.activity_page(ActivityPageParams {
                kind,
                limit: number(limit)?,
                ..ActivityPageParams::default()
            })?)
        }
        ["apps"] => value(client.apps_catalog(AppsCatalogParams::default())?),
        ["apps", "refresh"] => value(client.apps_catalog(AppsCatalogParams {
            refresh: true,
            ..AppsCatalogParams::default()
        })?),
        ["apps", "refresh", keyword] => value(client.apps_catalog(AppsCatalogParams {
            refresh: true,
            keyword: Some((*keyword).into()),
            ..AppsCatalogParams::default()
        })?),
        ["apps", keyword] => value(client.apps_catalog(AppsCatalogParams {
            keyword: Some((*keyword).into()),
            ..AppsCatalogParams::default()
        })?),
        _ => Err(CliError::Arguments),
    }
}
