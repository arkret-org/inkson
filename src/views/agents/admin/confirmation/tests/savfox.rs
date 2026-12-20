//! Exercise the native Savfox vault and persisted channel in separate processes.
//! Only public claims, proposals and proofs cross the host boundary.
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

use super::{KeyState, exercise_confirmation};

struct Worker {
    binary: PathBuf,
    home: tempfile::TempDir,
    service: String,
}

impl Worker {
    fn run(&self, operation: &str) -> anyhow::Result<String> {
        let dir = self.home.path();
        let output = dir.join(format!("{operation}.json"));
        let result = Command::new(&self.binary)
            .env("SAVFOX_HOME", dir)
            .arg(operation)
            .arg(dir)
            .arg(dir.join("target.json"))
            .arg(&output)
            .arg(&self.service)
            .output()?;
        anyhow::ensure!(
            result.status.success(),
            "Savfox {operation} failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(std::fs::read_to_string(output)?)
    }

    fn bootstrap(&self, state: &KeyState) -> String {
        let target = serde_json::json!({
            "base_url": "https://station.example/",
            "auth_base_url": "https://account.example/",
            "service_id": state.controller_account_id.station_id,
            "agent_id": state.agent_id,
            "controller": state.controller_account_id,
            "principal_control_realm_id": state.principal_control_realm_id
        });
        std::fs::write(
            self.home.path().join("target.json"),
            serde_json::to_vec(&target).unwrap(),
        )
        .unwrap();
        let first: serde_json::Value = serde_json::from_str(&self.run("create").unwrap()).unwrap();
        let reopened = self.run("load").unwrap();
        let current: serde_json::Value = serde_json::from_str(&reopened).unwrap();
        assert!(first["public_key"]["key"].is_string());
        assert_eq!(first["public_key"], current["public_key"]);
        reopened
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.home.path().join("target.json").is_file() {
            if let Err(error) = self.run("cleanup") {
                if std::thread::panicking() {
                    eprintln!(
                        "Savfox test vault cleanup failed for {}: {error}",
                        self.service
                    );
                } else {
                    panic!(
                        "Savfox test vault cleanup failed for {}: {error}",
                        self.service
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "requires SAVFOX_BINDING_WORKER and a native credential vault"]
fn savfox_cold_import_and_candidate_signatures_drive_inkson_confirmation() {
    let binary = std::env::var_os("SAVFOX_BINDING_WORKER").expect("set SAVFOX_BINDING_WORKER");
    let worker = Rc::new(Worker {
        binary: Path::new(&binary).canonicalize().unwrap(),
        home: tempfile::tempdir().unwrap(),
        service: arkret_wire::new_prefixed_uuid7("cotest-agent-binding-"),
    });
    let signer = Rc::downgrade(&worker);
    exercise_confirmation(
        |state| worker.bootstrap(state),
        move |pending| {
            let signer = signer.upgrade().unwrap();
            std::fs::write(
                signer.home.path().join("endpoint-proposal.json"),
                serde_json::to_vec(pending.request()).unwrap(),
            )
            .unwrap();
            signer.run("endpoint-candidate").unwrap()
        },
    );
    let lost: serde_json::Value = serde_json::from_str(&worker.run("lose_key").unwrap()).unwrap();
    assert_eq!(lost["bound_key_missing_stopped_request"], true);
}
