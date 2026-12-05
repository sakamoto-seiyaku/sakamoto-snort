//! Shared command-line client; the Android binary links no Product Core or VPP code.
use crate::{
    ClientError, ControlClient, NetworkContext, RuntimeProfile, Timeouts, MAX_FRAME_BYTES,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::io::{self, Read};
use std::time::Duration;

pub const USAGE: &str = "control --socket PATH [--timeout-ms N] METHOD [ARGUMENTS]\n    ping | status | start [root|vpn|linux_host] | stop | pause | resume\n    rules-export | rules-import REVISION JSON_FILE | rules-clear REVISION\n    rules-set-dns REVISION (off|IP [PORT])\n    rules-set-network-gate REVISION UID (wifi|mobile|vpn) (block|allow)\n    observations [CURSOR]";

pub fn run(args: impl IntoIterator<Item = String>) -> i32 {
    match run_command(args.into_iter().collect()) {
        Ok(value) => {
            println!("{value}");
            let rejected = matches!(value["stage"].as_str(), Some("prepare" | "transport"))
                || value["result"].as_u64().is_some_and(|result| result != 0)
                || value
                    .get("export_error")
                    .is_some_and(|value| !value.is_null());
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

fn value(result: impl Serialize) -> Result<Value, CliError> {
    serde_json::to_value(result).map_err(|error| ClientError::Protocol(error.to_string()).into())
}

fn run_command(args: Vec<String>) -> Result<Value, CliError> {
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
        ["rules-export"] => Ok(client.rules_export()?),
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
            Ok(client.rules_import(number(revision)?, document)?)
        }
        ["rules-clear", revision] => Ok(client.rules_clear(number(revision)?)?),
        ["rules-set-dns", revision, "off"] => {
            Ok(client.rules_set_dns(number(revision)?, false, None, None)?)
        }
        ["rules-set-dns", revision, ip, port @ ..] if port.len() <= 1 => Ok(client.rules_set_dns(
            number(revision)?,
            true,
            Some((*ip).into()),
            port.first().map(|n| number(n)).transpose()?,
        )?),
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
            Ok(client.rules_set_network_gate(number(revision)?, number(uid)?, context, blocked)?)
        }
        ["observations"] => Ok(client.observations(0)?),
        ["observations", cursor] => Ok(client.observations(number(cursor)?)?),
        _ => Err(CliError::Arguments),
    }
}
