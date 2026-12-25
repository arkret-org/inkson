use arkret_models_kernel::events_payloads::{DidMethod, JoinPolicyGate, JoinPolicyPayload};

fn split_policy_list(raw: &str) -> Vec<String> {
    let mut values = Vec::new();
    for value in raw
        .split(|ch: char| ch == ',' || ch == ';' || ch.is_ascii_whitespace())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if !values.iter().any(|existing| existing == value) {
            values.push(value.to_owned());
        }
    }
    values
}

fn normalize_did_method_entry(value: &str) -> Result<DidMethod, String> {
    let trimmed = value.trim().to_ascii_lowercase();
    let method = trimmed.strip_prefix("did:").unwrap_or(trimmed.as_str());
    DidMethod::new(format!("did:{method}")).map_err(|err| err.to_string())
}

fn normalize_principal_id_list(
    raw: &str,
    label: &str,
) -> Result<Vec<arkret_sdk::DidCoreId>, String> {
    let mut values = Vec::new();
    for value in split_policy_list(raw) {
        let value = arkret_sdk::DidCoreId::new(value).map_err(|err| format!("{label}: {err}"))?;
        if !values.iter().any(|existing| existing == &value) {
            values.push(value);
        }
    }
    Ok(values)
}

pub(crate) fn build_principal_admission_join_policy(
    enabled: bool,
    methods_raw: &str,
    allowed_ids_raw: &str,
    denied_ids_raw: &str,
) -> Result<Option<JoinPolicyPayload>, String> {
    if !enabled {
        return Ok(None);
    }
    let mut methods = Vec::new();
    for method in split_policy_list(methods_raw) {
        let method = normalize_did_method_entry(&method)?;
        if !methods.iter().any(|existing| existing == &method) {
            methods.push(method);
        }
    }
    let allowed_ids = normalize_principal_id_list(allowed_ids_raw, "allowed principal id")?;
    let denied_ids = normalize_principal_id_list(denied_ids_raw, "denied principal id")?;
    if methods.is_empty() && allowed_ids.is_empty() && denied_ids.is_empty() {
        return Err("principal admission requires a method, allowlist id, or denylist id".into());
    }
    Ok(Some(JoinPolicyPayload {
        gates: vec![JoinPolicyGate::PrincipalAdmission {
            gate_key: arkret_wire::JoinPolicyGateId::new("principal-admission")?,
            auto_resolve: Some(true),
            allowed_did_methods: (!methods.is_empty()).then_some(methods),
            allowed_principal_ids: (!allowed_ids.is_empty()).then_some(allowed_ids),
            denied_principal_ids: (!denied_ids.is_empty()).then_some(denied_ids),
            allowed_account_ids: None,
            denied_account_ids: None,
            allowed_actor_ids: None,
            denied_actor_ids: None,
        }],
        combinator: "all".into(),
        directory_hint: None,
    }))
}

#[cfg(test)]
mod principal_admission_policy_tests {
    use super::*;

    #[test]
    fn principal_admission_policy_normalizes_method() {
        let policy = build_principal_admission_join_policy(true, "webvh", "", "")
            .unwrap()
            .unwrap();
        let policy = serde_json::to_value(policy).unwrap();
        assert_eq!(
            policy["gates"][0]["allowed_did_methods"],
            serde_json::json!(["did:webvh"])
        );
        assert_eq!(policy["gates"][0]["kind"], "principal_admission");
    }

    #[test]
    fn principal_admission_policy_requires_selector() {
        let err = build_principal_admission_join_policy(true, "", "", "").unwrap_err();
        assert!(err.contains("requires"));
    }
}
