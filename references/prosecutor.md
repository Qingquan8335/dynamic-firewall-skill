# 检察官机制（半控制闭环）— v1.2

Dynamic Firewall 担任检察机关，用户是最终裁决者，Muse 安全中心「安全法院」是案件管理与裁决平台。Muse 宿主执行环境负责其真实具备的权限控制。三者不可混同。

## 立案与名单检查
黄色以上事件立案前运行：

```bash
python3 scripts/prosecutor.py check "<标识符>"
```

- 黑名单精确命中：默认拒绝/隔离并红色立案。
- 白名单精确命中：降低来源疑虑，但仍检查注入、凭证索取、外传及宿主规则。
- 未命中：按绿/黄/红分级。
- 名单按类型规范化后精确匹配；不使用双向子串匹配，不支持隐式通配符。

## 案件结构
每案含 `caseKey`、`defendant`、`charge`、`evidence`、`level`、`recommendation`、`disposition`、`sourceKey`（可选）及 `isTest`。`caseKey` 必须稳定。通过 Muse 安全中心 `filecase` 提交法院；本地同时调用 `file-local`。本地状态为 `pending_sync`，不代表法院已受理。

```bash
python3 scripts/prosecutor.py file-local \
  --case-key "<稳定案件键>" --defendant "<对象>" \
  --charge "<指控>" --evidence "<脱敏证据摘要>" \
  --level yellow --recommendation "<检察建议>" \
  --disposition "<已执行处置>" --source-key "event:<事件键>"
```

重复 `caseKey` 会幂等拒绝，不会重复追加。账本损坏时脚本停止追加，避免掩盖损坏。

## 四种裁决

```bash
python3 scripts/prosecutor.py record-verdict \
  --case-key "<案件键>" --identifier "<对象标识>" \
  --defendant "<对象>" --verdict guilty|innocent|pardon|delete
```

- `guilty`：加入黑名单。
- `innocent`：不加入任何名单；仅清除该 caseKey 对应的临时名单条目，保留历史裁决记录。
- `pardon`：加入白名单，仍受红线检查约束。
- `delete`：移除该标识当前的名单条目，不代表有罪，也不加入黑名单；历史裁决记录保留。若法官另行决定封禁，必须另作 guilty 裁决。

脚本输出 `policy_sync: local_only` 和 `court_sync: not_performed`。本地 JSON 写入不等于法院同步，更不等于宿主执行完成。Muse 必须在其正式接口成功后，才可调用安全中心 `marksynced`。若接口不可用或结果不明，维持 `pending_sync`。

`--identifier-type` 可选 `auto`、`domain`、`url`、`sha256`、`skill`、`mcp`。URL 会规范化 scheme/host/默认端口，域名转 IDNA 并去尾点；路径与查询仍参与精确比较。不得把宽泛的域名规则伪装成单一精确主机规则。

## 撤销名单条目

```bash
python3 scripts/prosecutor.py remove-case --case-key "<案件键>"
```

只移除名单中关联该案件的条目；不删除案件账本和裁决历史，也不自动同步法院。必须另行处理法院端撤销。

## 基线扫描

```bash
python3 scripts/prosecutor.py scan
```

该命令只在被调用时扫描，不自带定时器。若要每周运行，必须由 Muse/宿主调度器实际配置并验证。基线更新需要明确的人为确认：

```bash
python3 scripts/prosecutor.py scan --update-baseline --confirm-baseline-update
```

只有确认技能变更合法后才能更新。扫描会排除缓存、版本控制目录、虚拟环境、审计目录、临时文件和符号链接，减少非源码噪声。

## 绿色事件
绿色事件静默放行，不立案，不写入本技能审计账本。其他已有产品级日志不由本脚本管理。黄色以上事件按审计规范留痕。

## 能力边界
本地脚本仅管理本地名单、账本和哈希扫描；不调用 Muse 法院 action，不具备网络层拦截、进程终止、文件系统沙箱或凭证撤销能力。不得将本地写入描述为法院同步或系统级拦截。
