//! `[credential.approval]` 短期审批租约配置域（文件专属，无 env 名）。

use {super::super::validate::config_error, crate::error::Result};

/// 默认租约时长（秒）：`0` 表示禁用。
pub const CREDENTIAL_LEASE_SECS_DEFAULT: u64 = 0;
/// 单个租约默认最多命中次数。
pub const CREDENTIAL_LEASE_MAX_USES_DEFAULT: usize = 8;

/// 文件层 `[credential.approval]` 租约原始声明（未校验；缺省在 [`load`] 补齐）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialLeaseFileConfig {
    pub lease_secs: Option<u64>,
    pub lease_max_uses: Option<usize>,
}

/// 已校验的租约配置（`Config` 字段的装配输入）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialLeaseParts {
    pub lease_secs: u64,
    pub lease_max_uses: usize,
}

impl Default for CredentialLeaseParts {
    fn default() -> Self {
        Self {
            lease_secs: CREDENTIAL_LEASE_SECS_DEFAULT,
            lease_max_uses: CREDENTIAL_LEASE_MAX_USES_DEFAULT,
        }
    }
}

/// 解析租约配置：缺省关闭、最多次数 8；`lease_max_uses = 0` fail-closed。
pub fn load(file: Option<CredentialLeaseFileConfig>) -> Result<CredentialLeaseParts> {
    let parts = match file {
        Some(cfg) => CredentialLeaseParts {
            lease_secs: cfg.lease_secs.unwrap_or(CREDENTIAL_LEASE_SECS_DEFAULT),
            lease_max_uses: cfg
                .lease_max_uses
                .unwrap_or(CREDENTIAL_LEASE_MAX_USES_DEFAULT),
        },
        None => CredentialLeaseParts::default(),
    };
    if parts.lease_max_uses == 0 {
        return Err(config_error(
            "credential.approval.lease_max_uses",
            "[credential.approval].lease_max_uses 须 >= 1（0 拒绝启动）",
        ));
    }
    Ok(parts)
}
