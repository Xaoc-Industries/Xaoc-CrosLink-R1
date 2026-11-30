use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Command {
    Status,
    
    GetConfig,
    RestartClient { peer: String, key_port: u16 },
    Rekey { peer: String, key_port: u16 },
    RestartServer { server_id: u8 },
    Kick {
        server_id: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        net_id: Option<u8>,
    },
    
    
    Exec { cmd: String },
    RotateController { pubkey: String, sig: String },
}

impl Command {
    
    pub fn label(&self) -> String {
        match self {
            Command::Status => "status refresh".into(),
            Command::GetConfig => "configuration read".into(),
            Command::RestartClient { peer, key_port } => format!("restart of client {peer}:{key_port}"),
            Command::Rekey { peer, key_port } => format!("rekey of {peer}:{key_port}"),
            Command::RestartServer { server_id } => format!("restart of server {server_id}"),
            Command::Kick { server_id, net_id: Some(n) } => format!("kick of session {n} on server {server_id}"),
            Command::Kick { server_id, net_id: None } => format!("kick of all sessions on server {server_id}"),
            Command::Exec { cmd } => format!("shell command: {cmd}"),
            Command::RotateController { .. } => "controller rotation".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Document {
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<Value>,
    #[serde(default)]
    pub commands: Vec<Command>,
}


#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct AckInfo {
    
    pub seq: Option<u64>,
    
    pub ok: bool,
    
    pub applied: bool,
    
    pub code: Option<String>,
    pub changes: Vec<String>,
    pub errors: Vec<String>,
    
    pub next_seq: Option<u64>,
    pub desired_sha256: Option<String>,
    
    pub config: Option<Value>,
}


fn legacy_code(errors: &[String]) -> Option<&'static str> {
    let text = errors.join(" ");
    if text.contains("stale seq") {
        Some("stale_seq")
    } else if text.contains("signer is not the pinned controller") {
        Some("wrong_signer")
    } else if text.contains("no controller pinned yet: the first message must have seq 0") {
        Some("seq_zero_required")
    } else if text.contains("no controller pinned yet") {
        Some("pubkey_required")
    } else {
        None
    }
}

impl AckInfo {
    pub fn from_value(v: &Value) -> AckInfo {
        let strings = |k: &str| -> Vec<String> {
            v[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default()
        };
        let errors = strings("errors");
        let ok = v["ok"].as_bool().unwrap_or(false);
        let code = v["code"].as_str().map(str::to_owned).or_else(|| {
            if ok { None } else { legacy_code(&errors).map(str::to_owned) }
        });
        AckInfo {
            seq: v["seq"].as_u64(),
            ok,
            
            applied: v["applied"].as_bool().unwrap_or(ok),
            code,
            changes: strings("changes"),
            errors,
            next_seq: v["next_seq"].as_u64().or_else(|| v["status"]["daemon"]["next_seq"].as_u64()),
            desired_sha256: v["desired_sha256"].as_str().map(str::to_owned),
            config: v.get("config").filter(|c| !c.is_null()).cloned(),
        }
    }

    
    pub fn summary(&self) -> String {
        if !self.errors.is_empty() {
            return self.errors.join("; ");
        }
        match self.changes.len() {
            0 => "No changes were needed".into(),
            _ => self.changes.join("; "),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn documents_omit_absent_sections_and_tag_commands() {
        let d = Document { seq: 4, commands: vec![Command::GetConfig, Command::Kick { server_id: 2, net_id: None }], ..Default::default() };
        let s = serde_json::to_string(&d).unwrap();
        assert_eq!(s, r#"{"seq":4,"commands":[{"op":"get_config"},{"op":"kick","server_id":2}]}"#);
        let d = Document { seq: 1, server: Some(json!([])), client: Some(json!([])), commands: vec![] };
        assert_eq!(serde_json::to_string(&d).unwrap(), r#"{"seq":1,"server":[],"client":[],"commands":[]}"#);
    }

    #[test]
    fn modern_ack_is_parsed_completely() {
        let a = AckInfo::from_value(&json!({
            "type": "ack", "seq": 7, "ok": false, "applied": true, "code": "applied_with_errors",
            "changes": ["server 1 started"], "errors": ["route: x"], "next_seq": 8, "desired_sha256": "abc",
            "config": { "server": [], "client": [] }
        }));
        assert_eq!((a.seq, a.next_seq), (Some(7), Some(8)));
        assert!(a.applied && !a.ok);
        assert_eq!(a.code.as_deref(), Some("applied_with_errors"));
        assert!(a.config.is_some());
        assert_eq!(a.summary(), "route: x");
    }

    #[test]
    fn legacy_ack_codes_are_recovered_from_text() {
        let stale = AckInfo::from_value(&json!({ "ok": false, "errors": ["stale seq 3 (last accepted 9)"] }));
        assert_eq!(stale.code.as_deref(), Some("stale_seq"));
        assert!(!stale.applied);
        let foreign = AckInfo::from_value(&json!({ "ok": false, "errors": ["unauthorized: signer is not the pinned controller"] }));
        assert_eq!(foreign.code.as_deref(), Some("wrong_signer"));
        let zero = AckInfo::from_value(&json!({ "ok": false, "errors": ["no controller pinned yet: the first message must have seq 0 (got 4)"] }));
        assert_eq!(zero.code.as_deref(), Some("seq_zero_required"));
        let ok = AckInfo::from_value(&json!({ "ok": true, "seq": 2, "changes": [], "status": { "daemon": { "next_seq": 3 } } }));
        assert!(ok.applied && ok.code.is_none());
        assert_eq!(ok.next_seq, Some(3), "falls back to the embedded status");
        assert_eq!(ok.summary(), "No changes were needed");
    }
}
