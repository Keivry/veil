//! `[credential.approval]` 租约文件专属键用例：默认值、显式生效、非法值 fail-closed、
//! FileOnly 值不进 env map 且经 `FileLayerOutcome.credential_approval` 进入 `Config`。

use super::*;

fn apply_with_file(env: &mut HashMap<String, String>) -> Config {
    let outcome = apply_config_file(env).expect("文件层应用须成功");
    Config::load_from_with_file(env, outcome).expect("合并后配置须可加载")
}

#[test]
fn credential_lease_defaults_when_absent() {
    let file = TempFile::new("no-lease.toml", "[credential]\nvault_backend = \"mock\"\n");
    let mut env = with_config_file(&file);
    let outcome = apply_config_file(&mut env).expect("文件层须应用成功");
    assert!(
        outcome.credential_approval.is_none(),
        "未声明 [credential.approval] 时产物须为 None"
    );
    let cfg = Config::load_from_with_file(&env, outcome).expect("配置须可加载");
    assert_eq!(cfg.credential_lease_secs, 0);
    assert_eq!(cfg.credential_lease_max_uses, 8);

    let env_only = Config::from_env_map(base_env()).expect("无文件配置须可加载");
    assert_eq!(env_only.credential_lease_secs, 0);
    assert_eq!(env_only.credential_lease_max_uses, 8);
}

#[test]
fn credential_lease_section_flows_through_outcome_into_config() {
    let file = TempFile::new(
        "lease.toml",
        "[credential.approval]\nlease_secs = 120\nlease_max_uses = 3\n",
    );
    let mut env = with_config_file(&file);
    let outcome = apply_config_file(&mut env).expect("文件层须应用成功");
    let declared = outcome
        .credential_approval
        .as_ref()
        .expect("声明租约键后产物须有值");
    assert_eq!(declared.lease_secs, Some(120));
    assert_eq!(declared.lease_max_uses, Some(3));

    let cfg = Config::load_from_with_file(&env, outcome).expect("合并后配置须可加载");
    assert_eq!(cfg.credential_lease_secs, 120);
    assert_eq!(cfg.credential_lease_max_uses, 3);

    for key in ["CREDENTIAL_LEASE_SECS", "CREDENTIAL_LEASE_MAX_USES"] {
        assert!(
            !env.contains_key(key),
            "FileOnly 键不得被写进 env map: {key}"
        );
    }
}

#[test]
fn credential_lease_zero_secs_is_disabled_and_accepted() {
    let file = TempFile::new(
        "lease-disabled.toml",
        "[credential.approval]\nlease_secs = 0\nlease_max_uses = 1\n",
    );
    let mut env = with_config_file(&file);
    let cfg = apply_with_file(&mut env);
    assert_eq!(cfg.credential_lease_secs, 0);
    assert_eq!(cfg.credential_lease_max_uses, 1);
}

#[test]
fn credential_lease_invalid_values_fail_closed() {
    let file = TempFile::new(
        "lease-zero-uses.toml",
        "[credential.approval]\nlease_max_uses = 0\n",
    );
    let mut env = with_config_file(&file);
    let err = match apply_config_file(&mut env) {
        Err(err) => err.to_string(),
        Ok(outcome) => Config::load_from_with_file(&env, outcome)
            .expect_err("lease_max_uses = 0 须拒启动")
            .to_string(),
    };
    assert!(
        err.contains("credential.approval.lease_max_uses"),
        "错误信息须指名 lease_max_uses: {err}"
    );

    for (content, needle) in [
        ("[credential.approval]\nlease_secs = -1\n", "lease_secs"),
        (
            "[credential.approval]\nlease_max_uses = -1\n",
            "lease_max_uses",
        ),
    ] {
        let file = TempFile::new("lease-negative.toml", content);
        let mut env = with_config_file(&file);
        let err = apply_config_file(&mut env)
            .expect_err("负数须在 TOML 反序列化阶段失败")
            .to_string();
        assert!(err.contains(needle), "错误须含 {needle}: {err}");
    }
}

#[test]
fn credential_lease_mappings_are_file_only_scalars_not_structure_roots() {
    assert!(
        !FILE_ONLY_KEYS.contains(&"credential") && !FILE_ONLY_KEYS.contains(&"credential.approval"),
        "credential 不得登记为文件专属结构键根"
    );
    for key in [
        "credential.approval.lease_secs",
        "credential.approval.lease_max_uses",
    ] {
        let mapping = mapping_for(key).unwrap_or_else(|| panic!("{key} 须在封闭映射表中"));
        assert!(
            matches!(mapping.target, MappingTarget::FileOnly),
            "{key} 的映射目标须为 FileOnly"
        );
        assert!(
            mapping.env_explicit_names.is_empty(),
            "{key} 不得声明 env 显式名"
        );
    }
    assert_eq!(MAPPINGS.len(), 52, "封闭映射表须恰 52 行");
}
