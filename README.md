# sudo 审批闸门（AstrBot 插件）

给 AstrBot 用的 root 执行闸门：命令先过一次独立的风险审核，再由管理员在聊里点按钮批准，批准后插件用内部保存的密码提权执行。

LLM 拿不到 shell 的直通权限，只能"申请"，执行与否由按钮决定。

## 流程

1. LLM 调 `sudo_request(command, reason)` —— 只拿审批结论和票据，**不执行**
2. 插件把命令（连同 cwd、用户、系统信息）丢给一个**无上下文**模型，只问风险，不给对话历史
3. 发一条带按钮的消息：
   - 审核放行 → `[确认执行] [取消]`
   - 审核拒绝或 risk=high → `[无视风险] [取消]`
4. 点「无视风险」不执行，先弹**二次确认** `[确认执行] [取消]`
5. 批准后 LLM 再用 `sudo_run(ticket)` 凭票据执行；票据一次性，默认 60 秒内有效。票据号可以只给前 8 位（前缀命中多张时会拒绝并要求写长点）
6. 长命令改用 `sudo_request(command, reason, background=True)`：批准后直接后台拉起，日志落 `data/plugin_data/astrbot_plugin_sudo_gate/jobs/`，用 `sudo_job(job_id)` 查进度
7. 执行时用插件内部保存的密码 `sudo -S` 提权，全程追加到 `data/plugin_data/astrbot_plugin_sudo_gate/audit.jsonl`

## 一次性装好

把目录放进 `AstrBot/data/plugins/`，重启或重载，然后在插件设置里填一次 `sudo_password`。填完加载时会被加密写进 `data/plugin_data/astrbot_plugin_sudo_gate/secret.enc`（0600），配置里的明文自动清空。数据统一放在 `AstrBot/data/plugin_data/astrbot_plugin_sudo_gate/`，重装或升级插件不会丢。

## 配置

| 项 | 说明 |
|---|---|
| `provider_id` | 审核模型。留空=跟随对话默认模型 |
| `agent_nickname` | 审批卡上的称呼。留空=自动用当前 persona 名，取不到则显示「助手」 |
| `timeout_seconds` | 审批等待，默认 90。必须小于框架的工具执行超时（默认 120 秒） |
| `sudo_password` | 填一次。加载时加密写入 `data/plugin_data/astrbot_plugin_sudo_gate/secret.enc`（0600），配置里的明文自动清空 |
| `approver_umo` | 留空=发到发起会话；填 unified_msg_origin 可固定发给管理员私聊 |
| `max_output_chars` | 回传输出上限，默认 4000。不超就原样回传，超了只回尾部 |
| `command_timeout_seconds` | 同步执行等待上限，默认 120。受框架 120 秒工具超时硬顶，实际最多生效 110 秒；更长请用 `background=true` |
| `audit_keep` | 审计保留条数，默认 500（下限 100）。超了从头部裁掉，不轮转文件 |
| `job_log_max_mb` | 后台任务日志保留上限，默认 10 MB。**任务跑完后**超限只保留尾部，不杀进程；填 0 不裁 |
| `job_file_limit_mb` | 后台任务单文件写入上限，默认 **0（不限）**。靠 `ulimit -f` 实现，属进程级限制，会连带管住命令自己写的文件（`apt install` / `docker save` / `dd` 写大文件会被 SIGXFSZ 杀掉），只在需要防刷屏时开 |

## 审批卡长什么样

```
【sudo 请求 · 大肥鱼】编号 abcd1234
命令：
apt update
审核：风险低 · 放行
[确认执行] [取消]
```

标题里的称呼取 `agent_nickname`，留空就用当前 persona 的名字——所以换 persona 名字变了，卡上也会跟着变。被判定危险时换一张卡：

```
【sudo 请求 · 大肥鱼】编号 abcd1234
…
这条已被判为危险，确认键换成了「无视风险」。
[无视风险] [取消]
```

点「无视风险」后再来一张：

```
【sudo 请求 · 二次确认 · 大肥鱼】编号 abcd1234
…
你已选择无视风险，这一步才是真正执行。
[确认执行] [取消]
```

## 长命令：background

框架给单次工具调用只有 120 秒（`sudo_run` 同步执行时实测在这条线被砍，sync 模式因此自己收口在 110 秒）。`apt upgrade` 这种跑几分钟的命令不要用 `sudo_run`：

```
sudo_request(command="apt-get -y upgrade", reason="升级系统包", background=True)
```

批准后直接起后台进程，输出写 `data/plugin_data/astrbot_plugin_sudo_gate/jobs/<job>.log`，退出码写 `<job>.rc`，然后工具立刻返回 job 号。查进度：

```
sudo_job(job_id="<job>", tail_lines=40)
```

返回三种状态：`还在跑` / `已结束 · 退出码 N` / `进程没了但没留下退出码（可能被中断）`。后台任务不占用审批等待窗口，也不再经过按钮，随进程自己跑完；`jobs/` 只保留最近 50 组，旧的自动清掉。

## 输出回传

- stdout/stderr 合计不超过 `max_output_chars` 时，原样回传，不加任何包装
- 超过时只保留尾部 `max_output_chars` 个字符，并加上退出码与 stdout/stderr 标记
- 无输出时回 `没有输出（退出码 N）`

## 安全边界

- 密钥与密文（`data/plugin_data/astrbot_plugin_sudo_gate/key.bin`、`secret.enc`）都是 0600，同机保存：防的是配置被同步或备份带走，防不了能读你 home 目录的人
- 按钮回调走 AstrBot 的 button_action 注册表，带 action_id 与过期时间，点击时校验发送者必须是管理员
- 命令字符串在审批与执行之间不做任何改写，`bash -lc` 原样跑
- 非管理员会话发起、且没配 `approver_umo` 时直接拒绝，不弹审批
- 未配置 `admins_id` 时整个闸门 fail-closed：发起与审批都直接拒绝，不会因为管理员列表为空而放行任何人
- `sudo -S` 要占用 stdin 喂密码，交互式命令（vim、top）跑不了
- 审核调用复用 AstrBot 里已有的 provider 实例，不起子 Agent、不新建连接池

## 目录

```
astrbot_plugin_sudo_gate/
├── main.py            # 插件主体
├── metadata.yaml      # 插件元信息
├── _conf_schema.json  # 配置面板
├── README.md
└── README.md

运行时数据不落在插件目录，按 AstrBot 规范放在：

```
AstrBot/data/plugin_data/astrbot_plugin_sudo_gate/
├── key.bin  secret.enc      # sudo 密码的密钥与密文（0600）
├── tickets/                 # 审批票据
├── jobs/                    # 后台任务的日志与退出码
└── audit.jsonl              # 审计流水
```

## License

MIT
