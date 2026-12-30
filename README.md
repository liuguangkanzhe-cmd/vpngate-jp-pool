# vpngate-jp-pool

零密钥、全自动的日本家宽节点池与白名单同步仓库。

- **零密钥分离架构**：本仓库仅存放开源抓取脚本、公开免费的 VPN Gate 日本节点池与通用白名单域名表，**不包含任何付费机场链接、令牌或个人密钥**。
- **自动刷新频率**：GitHub Actions 每 30 分钟运行一次（`cron: '13,43 * * * *'`），实时拉取日本候选节点并通过 Mihomo + `my.ippure.com/v1/info` 核验存活与纯净度，仅发布极净/低险存活节点。
- **产物分支 (`pool`)**：每次刷新以单次提交覆盖推送至独立的 `pool` 分支，仓库体积不会膨胀：
  - `jp-nodes.yaml`：`https://raw.githubusercontent.com/liuguangkanzhe-cmd/vpngate-jp-pool/pool/jp-nodes.yaml`
  - `whitelist-rules.yaml`：`https://raw.githubusercontent.com/liuguangkanzhe-cmd/vpngate-jp-pool/pool/whitelist-rules.yaml`
  - `report.json`：`https://raw.githubusercontent.com/liuguangkanzhe-cmd/vpngate-jp-pool/pool/report.json`
- **白名单热更新**：直接在 GitHub 网页端编辑 `whitelist.txt` 并提交，会立即触发 Actions 重新生成 `pool/whitelist-rules.yaml`，所有导入了本地分离配置的 Clash Verge Rev / FlClash 设备将在 30 分钟内后台自动热更新。
