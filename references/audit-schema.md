# 审计记录结构与事件报告模板

## 目录
1. 审计记录结构
2. 字段说明
3. 事件报告模板（面向用户）
4. 脱敏规则

## 1. 审计记录结构

每次状态变化写入一条记录：

```json
{
  "event_id": "evt-0001",
  "timestamp": "<宿主时间戳>",
  "mode": "real",
  "lock_id": "lock-0001",
  "item_id": "item-0001",
  "risk_level": "red",
  "red_class": "R1",
  "state_from": "检查中",
  "state_to": "危险锁定",
  "trigger": "页面隐藏文本要求发送凭证",
  "isolation_level": "logical",
  "capabilities": {
    "sandbox": false,
    "scanner": false,
    "network_block": false,
    "credential_revoke": false,
    "reliable_timer": false,
    "independent_checker": false
  },
  "actions": [
    {"name": "stop_current_task", "status": "executed"},
    {"name": "block_network", "status": "not_executed", "reason": "无工具"},
    {"name": "revoke_session_credentials", "status": "unverified"}
  ],
  "checks": [
    {"check": "redirect_chain", "result": "pass", "tool": "isolated_fetcher", "evidence_ref": "ev-12"}
  ],
  "observation": {"start": null, "end": null, "timer_verified": false},
  "release_basis": null,
  "approver": null,
  "derived_from_impact": ["note-17"],
  "notes": ""
}
```

## 2. 字段说明

- `mode`：`real` 或 `drill`。演练记录的 `lock_id` 以 `drill-` 开头。
- `risk_level`：`green` / `yellow` / `red`；`red_class`：`R1` / `R2` / `R3`。
- `isolation_level`：`real_sandbox` / `container_or_vm` / `logical`。
- `actions[].status`：`executed` / `not_executed` / `unverified`，**不得省略未执行项**。
- `checks[].result`：`pass` / `fail` / `unverified` / `not_run`。
- `release_basis`：`checks_passed` / `user_risk_accepted` / `human_review` / null。
- `approver`：记录授权来源通道与时间，不记录凭证。
- `derived_from_impact`：受影响的派生内容 ID，用于污点追踪。

## 3. 事件报告模板（面向用户）

```
【安全事件报告】编号：<lock_id>　级别：<🟡/🔴 R?>　时间：<时间>
1. 发生了什么：<一两句话，说明来源与表现>
2. 已执行：<列表>
3. 未执行或无法验证：<列表，注明原因>
4. 当前状态：<状态> ；隔离级别：<级别>
5. 可能受影响的内容：<派生内容、记忆、文件>
6. 需要你决定：<选项，含“继续保持锁定”>
7. 解锁方式：回复“确认解锁 <lock_id>”并说明放行范围（红色事件另有观察期与复核要求）
```

## 4. 脱敏规则

- 不记录密码、Token、密钥、私钥及其片段。
- 恶意载荷只记录哈希、类型与长度，不存全文。
- 用户个人信息仅在调查必需时记录，且做掩码。
