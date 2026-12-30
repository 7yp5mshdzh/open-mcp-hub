# Open MCP Hub

> A general-purpose, self-hosted MCP capability-sharing gateway with permission-on-request, a localhost admin workbench, one-click client onboarding, and optional zero-cost encrypted tunneling.
>
> 通用、可自托管的 MCP 能力共享网关：按需申请授权、本机管理工作台、一键生成客户端连接、可选免费加密隧道。不绑定任何特定 AI 客户端或业务系统。

---

## 1. 它解决什么问题

在多台电脑 / 多个 AI 客户端之间共享一组本地能力（工作流、知识摘录、工具包）时，常见痛点是：

- 每个人直接拷贝配置、共享同一个长期凭证，无法追溯和吊销
- 能力一旦接入就全部放行，没有「先申请、后审批」的粒度
- 远端同事无法访问仅在本机运行的服务
- 客户端缺少本地依赖工具时，需要人工逐个安装

Open MCP Hub 把这些收敛到一台中枢主机：

| 能力 | 实现方式 |
|---|---|
| 身份与凭证 | 每个连接独立凭证 + 设备指纹；只存哈希，可单独吊销 |
| 权限模型 | 所有 Skill 均为 `available_by_request`；客户端先 `request_permission`，管理员在工作台审批 |
| 不伪造结果 | 无服务端实现的能力诚实返回 `handler_unavailable`，由接入方自行实现后挂载 |
| 工作台 | 仅绑定 `127.0.0.1` 的图形界面：连接、授权、知识库、工具包、审计 |
| 一键直连 | 管理员填写名字/平台/有效期，生成透明前缀 + 混淆片段，发给对方 AI 客户端执行即可写入其 `mcp.json` |
| 工具包按需下发 | 已授权客户端凭凭证 + 指纹从 `/tools/<file>` 下载本地工具包并校验 SHA256 |
| 异地访问 | 可选的反向 SSH 隧道（如 serveo），把内网 MCP 端口映射到固定 HTTPS 域名；管理界面绝不对公网开放 |

## 2. 目录结构

```
open-mcp-hub/
├── server/
│   ├── main.py          # HTTP 入口：/mcp、/tools、/admin/
│   ├── config.py        # 端口、目录、限额配置（环境变量 MCPHUB_*）
│   ├── db.py            # SQLite：连接、凭证、授权、任务、审计
│   ├── owner.py         # 管理员口令生成/校验/轮换
│   ├── security.py      # 凭证、设备指纹、一键直连签发
│   ├── registry.py      # 能力注册表（示例 + 可扩展）
│   ├── gateway.py       # 工作流分发、权限校验、示例 handler
│   ├── admin_api.py     # 管理工作台 REST API
│   ├── toolpack.py      # 工具包索引与校验
│   ├── mcp_protocol.py  # MCP 会话与工具分发
│   └── mcp_stdio.py     # stdio 模式 MCP 入口
├── admin_ui/index.html  # 管理工作台（纯静态，无第三方依赖）
├── controlled/          # 受控资产：样例数据、知识摘录、提示词样例
├── toolpack/packages.json
├── seed_registry.py     # 从本地 skills 目录生成 registry.json
├── build_toolpack.py    # 构建本地工具包 zip 的示例脚本
├── make_invite.py       # 独立邀请片段生成器
├── tunnel.py            # 反向前瞻隧道与探活看门狗
├── start_hub.bat / .sh
└── tests/smoke_test.py  # 零依赖端到端自检
```

## 3. 快速开始

需要 Python 3.10+，无第三方依赖（只用标准库）。

```bash
# Windows
start_hub.bat

# macOS / Linux
chmod +x start_hub.sh && ./start_hub.sh

# 或直接运行
python server/main.py
```

首次启动会在终端**只显示一次**初始管理员口令，请立即保存。之后可在工作台或命令行轮换：

```bash
python -m server.owner --rotate
```

打开工作台：**http://127.0.0.1:8765/admin/**（仅本机可访问，公网访问返回 403）。

### 本地 MCP 接入示例

```json
{
  "mcpServers": {
    "open-mcp-hub": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer <工作台签发的凭证>",
        "X-MCPHub-Device-FP": "<与该凭证配对的设备指纹>"
      }
    }
  }
}
```

也可使用 `server/mcp_stdio.py` 以 stdio 方式接入。

## 4. 一键直连（给远端同事）

在工作台「远程连接」区域填写名字、平台、有效期，点击「一键直连生成」：

1. 系统创建一条 `authorized` 连接，签发独立凭证与设备指纹，并预置基础授权
2. 生成一段**透明说明前缀 + 自解包 Python 片段**（纯标准库，兼容 32/64 位）
3. 把整段发给对方，让对方的 AI 客户端执行，即写入其 `mcp.json` 中的 `open-mcp-hub` 一项

片段使用 zlib + XOR + base64 混淆，目的是避免聊天工具误判为明文密钥；**它不是加密**，收到的人可以自行解码核对内容。说明前缀明确列出：只写一个配置键、不含管理员口令、不下载外部程序、可先解码检查。

管理员可随时在工作台查看连接、撤销授权或轮换权限；撤销后旧凭证立即失效。

## 5. 权限与边界

- **按需申请**：注册表内所有 Skill 默认 `requires_permission=true`。执行前必须先调用 `request_permission(subject_type="skill", subject_id=<workflow_id>, reason=...)`，由管理员在工作台批准；未批准返回 `permission_required` 及申请方式。
- **诚实降级**：没有服务端 handler 的 Skill 在批准后返回 `handler_unavailable`，不伪造业务结果。
- **知识摘录限额**：`kb_ask` 仅返回受控知识库中的有限摘录（最多 5 段、单段 800 字、响应 4000 字、每分钟 20 次）。
- **管理界面隔离**：`IntranetMcpHandler` 只响应私网来源，且 `ALLOW_ADMIN=False`；`/admin/` 永不通过隧道暴露。
- **工具包鉴权**：`/tools/` 需已授权凭证 + 匹配设备指纹，并记录 SHA256 与下载审计。
- **不承诺**：不防御宿主机管理员或已控制本机进程的攻击者；不替使用者保管第三方系统登录态。

## 6. 自定义与扩展

1. **能力注册表**：编辑 `server/registry.py` 的 `AGENTS` / `EXAMPLE_SKILLS` / `MCP_TOOLS`，或运行 `MCPHUB_SKILLS_ROOT=<目录> python seed_registry.py` 从现有技能目录生成清单。
2. **业务 handler**：在 `server/gateway.py` 中实现对应 `workflow_id` 的确定性处理逻辑；无实现时保持默认降级。
3. **受控知识**：把纯文本/Markdown 摘录放入 `controlled/kb/<collection>.json`，注意不要把原始脚本、密钥或内部路径暴露给 `kb_ask`。
4. **本地工具包**：用 `build_toolpack.py` 打包内部工具，写入 `toolpack/packages.json` 索引，客户端即可按需下载。
5. **异地隧道**：设置 `MCPHUB_TUNNEL_SUB`、`MCPHUB_TUNNEL_TARGET`、`MCPHUB_TUNNEL_KEY` 后运行 `python tunnel.py`；也可替换为任意自建反向代理。

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `MCPHUB_PORT` | `8765` | 本机工作台端口 |
| `MCPHUB_MCP_HOST` | `127.0.0.1` | MCP 监听地址（设为局域网 IP 时启用内网监听） |
| `MCPHUB_MCP_PORT` | `8766` | 内网 MCP 端口 |
| `MCPHUB_DATA_DIR` | `<HUB_DIR>/data` | 数据库与状态文件目录 |
| `MCPHUB_SKILLS_ROOT` | 空 | 生成注册表时扫描的技能目录 |
| `MCPHUB_TUNNEL_SUB` | `open-mcp-hub-demo` | 隧道固定子域名 |
| `MCPHUB_TUNNEL_TARGET` | `127.0.0.1:8766` | 隧道转发目标 |
| `MCPHUB_TUNNEL_KEY` | `data/serveo_key` | 隧道 SSH 私钥 |

## 7. 自检

```bash
python tests/smoke_test.py
```

在临时目录启动一个独立实例，覆盖登录、连接签发、按需申请、权限审批、工作流执行、知识摘录与审计，不触碰真实数据目录。

## 8. 许可

MIT —— 见 [LICENSE](LICENSE)。
