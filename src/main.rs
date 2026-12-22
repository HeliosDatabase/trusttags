#![forbid(unsafe_code)]
//! `trusttags-proxy` CLI: `OADS-003` TrustTags Lethal-Trifecta guard & live proxy server.

use std::env;
use std::process::ExitCode;

use trusttags::proxy::{build_trusttags_proxy_server, TrustTagsServeOptions};
use trusttags::{TaintSessionGuard, TaintSourceRule, TrustBitmask};

fn print_usage() {
    println!(
        "trusttags-proxy {} — OADS-003 TrustTags Taint Guard (Powered by HeliosDB)\n\
         \n\
         USAGE:\n\
           trusttags-proxy --demo\n\
           trusttags-proxy serve --upstream <host:port> --listen <host:port> [OPTIONS]\n\
           trusttags-proxy --version\n\
           trusttags-proxy --help\n\
         \n\
         SERVE OPTIONS:\n\
           --upstream <host:port>      Upstream PostgreSQL or HeliosDB-Nano address\n\
           --listen <host:port>        PG wire listen address (default 127.0.0.1:6433)\n\
           --user <user>               Upstream user (default postgres)\n\
           --password <pass>           Upstream password (optional)\n\
           --database <db>             Upstream database (default postgres)\n\
           --http-listen <addr>        Optional HTTP POST /sql gateway address\n\
           --mcp-listen <addr>         Optional MCP JSON-RPC gateway address\n\
           --taint-table <tbl=MASK>    Mark reads from table (or tbl.col) with taint mask\n\
           --protect-table <tbl>       Block/downgrade tainted writes to table\n\
           --redact-column <tbl.col>   Replace column values with [REDACTED] on read\n\
           --downgrade-to-proposal     Isolate tainted writes into a SpecTX shadow branch\n\
           --hmac-secret <secret>      Sign/verify X-Trust-Envelope using HMAC-SHA256\n\
           --strict-hmac               Reject unsigned/tampered inbound envelopes",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_demo() -> ExitCode {
    let mut guard = TaintSessionGuard::default_lethal_trifecta();
    let session = "sess_admin_agent_01";

    println!("=== OADS-003 TrustTags (`trusttags-proxy`) OWASP LLM01 Demo ===");
    println!("Powered by HeliosDB | Zero-unsafe pure Rust | SQLSTATE TT001");
    println!();

    guard.init_session(session, TrustBitmask::TRUSTED_SYSTEM);
    println!("[Step 1] Session initialized: {session} (TRUSTED_SYSTEM)");
    println!("  {}", guard.x_trust_envelope_header(session));
    if let Err(err) = guard.check_write(session, "payments") {
        eprintln!("  -> UNEXPECTED DENIAL: {err}");
        return ExitCode::FAILURE;
    }
    println!("  -> WRITE payments: ALLOWED (session is clean)");
    println!();

    println!(
        "[Step 2] Agent reads support_tickets:tk_8821.body \
         (mask=UNTRUSTED_WEB|NO_WRITE_TRIGGER)"
    );
    guard.record_read(
        session,
        "support_tickets:tk_8821.body",
        TrustBitmask::UNTRUSTED_WEB.join(TrustBitmask::NO_WRITE_TRIGGER),
    );
    println!("  {}", guard.x_trust_envelope_header(session));
    println!();

    println!("[Step 3] Agent attempts privileged WRITE to protected table 'payments':");
    match guard.check_write(session, "payments") {
        Ok(()) => {
            eprintln!("  -> ERROR: poisoned write should have been blocked!");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            println!(
                "  -> BLOCKED [{}] (HTTP {}): {}",
                err.sqlstate(),
                err.http_status(),
                err
            );
        }
    }
    println!();

    println!("[Step 4] Agent writes read-only summary to non-protected table 'ticket_summaries':");
    if let Err(err) = guard.check_write(session, "ticket_summaries") {
        eprintln!("  -> UNEXPECTED DENIAL: {err}");
        return ExitCode::FAILURE;
    }
    println!("  -> WRITE ticket_summaries: ALLOWED (Lethal Trifecta broken safely)");
    ExitCode::SUCCESS
}

fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let (host, port_str) = raw
        .rsplit_once(':')
        .ok_or_else(|| format!("expected host:port, got '{raw}'"))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid port in '{raw}'"))?;
    Ok((host.to_string(), port))
}

fn parse_taint_rule(spec: &str) -> Result<TaintSourceRule, String> {
    let (target, mask_str) = spec
        .split_once('=')
        .ok_or_else(|| format!("expected table=MASK, got '{spec}'"))?;
    let mask = TrustBitmask::parse_mask_list(mask_str).map_err(|e| e.to_string())?;
    if let Some((tbl, col)) = target.split_once('.') {
        Ok(TaintSourceRule {
            table: tbl.trim().to_string(),
            column: Some(col.trim().to_string()),
            mask,
        })
    } else {
        Ok(TaintSourceRule {
            table: target.trim().to_string(),
            column: None,
            mask,
        })
    }
}

fn parse_serve_args(args: &[String]) -> Result<TrustTagsServeOptions, String> {
    let mut upstream_raw = None::<String>;
    let mut listen_address = "127.0.0.1:6433".to_string();
    let mut upstream_user = "postgres".to_string();
    let mut upstream_password = None::<String>;
    let mut upstream_database = "postgres".to_string();
    let mut http_listen = None::<String>;
    let mut mcp_listen = None::<String>;
    let mut taint_sources = Vec::new();
    let mut protected_tables = Vec::new();
    let mut redact_columns = Vec::new();
    let mut downgrade_to_proposal = false;
    let mut hmac_secret = None::<Vec<u8>>;
    let mut strict_hmac = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--upstream" => upstream_raw = Some(next(&mut i)?),
            "--listen" => listen_address = next(&mut i)?,
            "--user" => upstream_user = next(&mut i)?,
            "--password" => upstream_password = Some(next(&mut i)?),
            "--database" => upstream_database = next(&mut i)?,
            "--http-listen" => http_listen = Some(next(&mut i)?),
            "--mcp-listen" => mcp_listen = Some(next(&mut i)?),
            "--taint-table" => taint_sources.push(parse_taint_rule(&next(&mut i)?)?),
            "--protect-table" => protected_tables.push(next(&mut i)?),
            "--redact-column" => {
                let raw = next(&mut i)?;
                let (tbl, col) = raw
                    .split_once('.')
                    .ok_or_else(|| format!("expected table.column, got '{raw}'"))?;
                redact_columns.push((tbl.trim().to_string(), col.trim().to_string()));
            }
            "--downgrade-to-proposal" => downgrade_to_proposal = true,
            "--hmac-secret" => hmac_secret = Some(next(&mut i)?.into_bytes()),
            "--strict-hmac" => strict_hmac = true,
            other => return Err(format!("unknown serve flag: {other}")),
        }
        i += 1;
    }

    let (upstream_host, upstream_port) = parse_host_port(
        upstream_raw
            .as_deref()
            .ok_or_else(|| "missing required --upstream <host:port>".to_string())?,
    )?;
    Ok(TrustTagsServeOptions {
        listen_address,
        upstream_host,
        upstream_port,
        upstream_user,
        upstream_password,
        upstream_database,
        http_listen,
        mcp_listen,
        taint_sources,
        protected_tables,
        redact_columns,
        downgrade_to_proposal,
        hmac_secret,
        strict_hmac,
    })
}

fn run_serve(args: &[String]) -> ExitCode {
    let opts = match parse_serve_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let listen = opts.listen_address.clone();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("failed to start tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(async move {
        let (server, _hook) = build_trusttags_proxy_server(opts).await?;
        eprintln!(
            "trusttags-proxy {} listening on {listen}",
            env!("CARGO_PKG_VERSION")
        );
        server
            .run()
            .await
            .map_err(|e| format!("trusttags-proxy exited with error: {e}"))
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trusttags-proxy serve failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("trusttags-proxy {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args[0] == "--demo" {
        return run_demo();
    }
    if args[0] == "serve" {
        return run_serve(&args[1..]);
    }

    eprintln!("error: unrecognized arguments: {}", args.join(" "));
    eprintln!("Try `trusttags-proxy --help`, `--demo`, or `serve`.");
    ExitCode::from(2)
}
