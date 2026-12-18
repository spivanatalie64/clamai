//! clamaiscan (Rust) -- ClamAI harness CLI.
//! Usage: clamai [--backend mock|ollama] [--root <dir>] "text" | file | -
//! Exit codes mirror clamscan: 0 clean, 1 suspicious, 2 malicious.
use clamai::*;
use std::path::PathBuf;
use std::process::ExitCode;

fn run<B: ClamBackend>(backend: B, root: &PathBuf, inputs: Vec<(String, String)>) -> u8 {
    let mut ai = ClamAI {
        backend,
        vault: Vault::open(&root.join("model/vault.json")).expect("open vault"),
        signatures: load_signatures(&root.join("scripts/signatures.lua")).expect("load signatures"),
        playbook: load_playbooks(&root.join("scripts/playbooks.lua")).expect("load playbooks"),
    };
    let mut worst = 0u8;
    for (name, text) in &inputs {
        let r = ai.scan(text);
        worst = worst.max(r.verdict.exit_code() as u8);
        println!("{name}: {} (score {}/100) -- {} | vault matches: {} | session wiped: {} | vault intact: {} | Clam ({}): {} ({})",
            r.verdict, r.score, r.action,
            if r.matched_ids.is_empty() { "none".into() } else { r.matched_ids.join(",") },
            r.session_wiped.map(|w| w.to_string()).unwrap_or_else(|| "n/a".into()),
            r.vault_intact,
            ai.backend.name(), r.model_verdict, r.model_reason);
    }
    worst
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut backend_kind = "mock".to_string();
    let mut root = PathBuf::from(".");
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--backend" => { backend_kind = args.get(i + 1).cloned().unwrap_or_default(); i += 2; }
            "--root" => { root = PathBuf::from(args.get(i + 1).cloned().unwrap_or_default()); i += 2; }
            other => { rest.push(other.to_string()); i += 1; }
        }
    }
    if rest.is_empty() {
        eprintln!("usage: clamai [--backend mock|ollama] [--root <dir>] \"text\" | file | -");
        return ExitCode::from(0);
    }
    let mut inputs: Vec<(String, String)> = Vec::new();
    for a in &rest {
        if a == "-" {
            use std::io::Read;
            let mut s = String::new();
            let _ = std::io::stdin().read_to_string(&mut s);
            inputs.push(("<stdin>".into(), s));
        } else if std::path::Path::new(a).is_file() {
            inputs.push((a.clone(), std::fs::read_to_string(a).unwrap_or_default()));
        } else {
            inputs.push(("<arg>".into(), a.clone()));
        }
    }
    // Default root: the repo root relative to the executable's crate
    // is unknowable at runtime; if ./model/vault.json is missing and
    // CLAMAI_ROOT is set, use that.
    if !root.join("model/vault.json").exists() {
        if let Ok(env_root) = std::env::var("CLAMAI_ROOT") {
            root = PathBuf::from(env_root);
        }
    }
    let code = if backend_kind == "ollama" {
        run(OllamaClam::default(), &root, inputs)
    } else {
        run(MockClam, &root, inputs)
    };
    ExitCode::from(code)
}
