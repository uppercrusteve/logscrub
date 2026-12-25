# logscrub

[![CI](https://github.com/uppercrusteve/logscrub/actions/workflows/ci.yml/badge.svg)](https://github.com/uppercrusteve/logscrub/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12%20%7C%203.13-blue.svg)](#怎么跑)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> 把日志、报错栈或 Agent 会话记录发给模型、同事或外部之前，先用 `logscrub` 把常见密钥与个人信息换成**稳定编号的占位符**，并生成一份**只有计数、不含原值**的体检报告。

**English TLDR:** `logscrub` is a zero-dependency Python 3.10+ CLI and library that replaces common secrets and PII in logs/text with stable per-category numbered placeholders (`<EMAIL_1>`, `<TOKEN_1>`, …), prints the scrubbed body plus a counts-only report, and **never modifies the input file by default**. Identical values in the same category share one number across the whole text. It is a best-effort pre-share hygiene check: it cannot guarantee that every secret is found and it does **not** replace rotating leaked credentials. No mapping is stored, returned, or written anywhere.

## 做什么

`logscrub` 是一个单文件输入、单次左到右扫描的文本脱敏工具：

- 把**私钥块、API token、JWT、Bearer 凭据、URL 查询参数里的密钥、URL userinfo、邮箱、中国大陆手机号、POSIX/Windows 用户主目录**（以及可选的 IPv4）替换成形如 `<EMAIL_1>`、`<TOKEN_2>` 的占位符。
- **相同原值、同一类别 → 相同编号**，编号按首次出现顺序分配，并在整段文本内保持稳定；不同类别各自从 1 开始编号（`<EMAIL_1>` 与 `<TOKEN_1>` 互不影响）。
- 除了被替换的敏感片段，其余字符、空白、换行符（包括 CRLF）原样保留，方便直接粘贴给他人或模型。
- 默认把脱敏正文写到标准输出，把按类别统计的**计数报告**写到标准错误；报告只有类别名与次数，**绝不包含被脱敏的原值**。
- 默认只读输入：不传 `--output` 时绝不写任何文件；即使传了 `--output`，如果目标与输入是同一个文件也会拒绝并返回退出码 2。
- 全程离线、无网络请求、无遥测、零第三方运行时依赖，只使用 Python 3.10+ 标准库。

## 检测规则

所有规则在引擎里都是明确写出的正则，并由测试逐条覆盖。测试夹具全部是合成的假数据。

| 类别 (`counts` 键) | 占位符 | 触发形状（摘要） |
| --- | --- | --- |
| `private_key` | `<PRIVATE_KEY_n>` | 完整 PEM 私钥块（`BEGIN … PRIVATE KEY…` 到同名 `END`，支持 `PRIVATE KEY`、`RSA`、`EC`、`DSA`、`OPENSSH`、`ENCRYPTED`、`PGP PRIVATE KEY BLOCK` 等标签），整块替换为一个占位符；也兜底截断/未闭合块：`BEGIN` 行加上紧随其后的 base64 行或 `Header: value` 行 |
| `token` | `<TOKEN_n>` | ① GitHub token：`ghp_`/`gho_`/`ghu_`/`ghs_` + 恰好 36 位字母数字；`ghr_` + 恰好 76 位；`github_pat_` + 22 位字母数字 + `_` + 59 位字母数字；长度不符不匹配。② `sk-` 开头的 key：`sk-` 后至少 20 位 `[A-Za-z0-9_-]`，覆盖 OpenAI 风格、`sk-proj-…`、Anthropic `sk-ant-…` 等。③ JWT：三段 base64url，前两段都以 `eyJ` 开头；支持空签名（`alg=none`）和签名段 `=` 填充。④ `Bearer <credential>`：保留 `Bearer ` 前缀，只替换至少 16 位的凭据 |
| `url_secret` | `<URL_SECRET_n>` | `?` 或 `&` 后、`=` 前的参数名（不区分大小写，整名匹配）属于：`key`、`token`、`secret`、`signature`、`sig`、`password`、`auth`、`api_key`/`apiKey`/`apikey`、`access_token`/`accessToken`、`refresh_token`、`id_token`、`auth_token`、`session_token`、`client_secret`、`passwd`、`pwd`、`authorization`、`session_id`/`sessionid`/`session`、`credential`/`credentials`、`X-Amz-Signature`、`X-Amz-Credential`、`X-Amz-Security-Token`、`X-Goog-Signature`、`X-Goog-Credential`。只替换参数值，保留 `?name=` 前缀；值在 `&`、`#`、空白、引号、尖括号、反引号或 `)` `]` `}` 处结束 |
| `credentials` | `<CREDENTIALS_n>` | 带 scheme 的 URL userinfo：`scheme://user:pass@`，把整个 `user:pass@` 替换为占位符、保留其后的主机名。user 为 URL 安全字符；password 非空且不含空白、`/`、`?`、`#`、未转义的 `@`（字面 `@` 按标准应写成 `%40`） |
| `email` | `<EMAIL_n>` | 常见 `local@domain.tld`：字母数字本地段与带点的域名，TLD 至少 2 个字母；句末句号不吞掉；`alice@localhost`、`@scope/pkg` 不匹配 |
| `phone` | `<PHONE_n>` | 中国大陆手机号：恰好 11 位 ASCII 数字、`1[3-9]` 开头、前后都不能紧邻数字 |
| `home` | `<HOME_n>` | ① POSIX：`/home/<user>/`（用户名 `[A-Za-z0-9._-]+`，结尾 `/` 在边界处可省略），包含结尾 `/` 一并替换；② Windows：`<盘符>:\Users\<name>\`（盘符为单个字母，路径分隔符可写成单反斜杠，也可写成原始 JSON 日志里的双反斜杠；完整路径中的用户名允许空格；不带结尾分隔符的裸路径只接受 `[A-Za-z0-9._-]+` 用户名）。两者共用同一类别编号 |
| `ip` | `<IP_n>` | **仅当显式传入 `--redact-ip`（或库参数 `redact_ip=True`）时启用**：合法 IPv4（每段 0–255），不紧邻 ASCII 字母数字、下划线或点；句末句号、`:port`、`/cidr` 不算相邻 |

### 稳定编号的细节

- 编号按**首次出现顺序**分配，计数 `counts` 统计**出现次数**（不是去重后的个数）：例如 `alice@example.com` 出现两次只占一个编号 `<EMAIL_1>`，但 `counts["email"] == 2`。
- 同一类别内，原值完全相同才共用编号；比较区分大小写。
- 少数形状做了归一化，使同一逻辑值更一致：
  - `Bearer <cred>` 与裸的同一 `<cred>`（JWT、`sk-…`、GitHub token 等）共用 `<TOKEN_n>` 编号；
  - PEM 块身份忽略 CRLF/LF 差异；首尾分隔符省略与否、以及 Windows 单/双反斜杠写法不改变 `<HOME_n>` 编号；
  - URL 查询参数的身份是被替换的值本身，所以 `?token=X&sig=X` 共用同一个 `<URL_SECRET_n>`。
- 占位符形如 `<类别名_序号>`，序号从 1 开始，不含任何可逆编码、哈希片段或原值片段。

### `--rules` 规则组

| 取值 | 启用类别 |
| --- | --- |
| `all`（默认） | 全部；外加 `ip` 仅在同时给了 `--redact-ip` 时启用 |
| `secrets` | `private_key`、`token`、`url_secret`、`credentials` |
| `pii` | `email`、`phone`、`home`，以及给了 `--redact-ip` 时的 `ip` |

未启用的类别仍然出现在 `counts` 中，值为 0。

## 怎么跑

环境要求：Python 3.10+（CI 覆盖 3.10 / 3.12 / 3.13），无第三方依赖，无需安装即可从仓库根目录运行。可选 `pip install .` 后会得到 `logscrub` 命令，等价于 `python -m logscrub`。

```bash
# 1) 默认：脱敏正文 → stdout，计数报告 → stderr，输入文件不动
python -m logscrub app.log > app.clean.log

# 2) 只体检，不打印正文：有发现退出 1，干净退出 0（适合 CI / pre-commit）
python -m logscrub --check app.log
python -m logscrub --check --json-summary app.log   # 退出码同上，stdout 只有 counts JSON

# 3) 只要计数 JSON，不打印正文；可同时落盘脱敏结果
python -m logscrub --json-summary app.log
python -m logscrub --json-summary --output app.clean.log app.log

# 4) 明确把脱敏正文写到新文件（原子替换；拒绝覆盖输入文件）
python -m logscrub --output app.clean.log app.log

# 5) 规则组 / 可选 IPv4 / 标准输入
python -m logscrub --rules pii app.log
python -m logscrub --rules secrets --json-summary app.log
python -m logscrub --redact-ip app.log
type app.log | python -m logscrub -        # Linux/macOS 用 cat app.log | ...
```

### 输出流与退出码

| 场景 | stdout | stderr | 退出码 |
| --- | --- | --- | --- |
| 默认（无 `--output`、无 `--json-summary`、无 `--check`） | 脱敏正文（UTF-8） | 计数报告（`logscrub: N finding(s)…` 或 `logscrub: no findings`） | 0（**即使有发现也是 0**，因为已输出脱敏正文） |
| `--output FILE` | 空 | 计数报告 | 0；无法写入或目标是输入文件本身 → 2 |
| `--json-summary`（无 `--output`） | 仅一行 counts JSON | 空 | 0（有发现也是 0） |
| `--json-summary --output FILE` | 仅一行 counts JSON | 空 | 0 |
| `--check` | 空 | 计数报告 | 有发现 → 1；无发现 → 0 |
| `--check --json-summary` | 仅一行 counts JSON | 空 | 有发现 → 1；无发现 → 0 |
| 用法错误、非法 flag、`--check` 与 `--output` 同用 | 空 | 错误信息 | 2 |
| 输入不存在 / 是目录 / 不可读 / 不是合法 UTF-8 / 输出不可写 | 空 | 错误信息 | 2 |

- `--json-summary` 的 stdout **只有 counts**，不包含正文、占位符或任何原值；JSON 始终包含全部 8 个类别（含 0），键按字母序输出，便于脚本稳定读取：

```json
{"counts": {"credentials": 0, "email": 1, "home": 0, "ip": 0, "phone": 0, "private_key": 0, "token": 1, "url_secret": 0}}
```

- 输入必须是 UTF-8 文本（严格解码，遇到非法字节返回 2 而不是悄悄替换）；读写都不做换行翻译，CRLF 原样保留。`INPUT` 省略或写 `-` 时从标准输入读取。
- `--output` 先在同目录写临时文件再原子替换，失败会清理临时文件；它从不修改输入文件，拒绝与输入相同的目标（包括经相对/绝对路径或硬链接解析后相同的路径）。
- 报告只列非零类别与次数，例如：

```text
logscrub: 3 finding(s) in 2 category(ies)
  token: 2
  email: 1
```

### 作为库使用

```python
from logscrub import CATEGORIES, scrub_text

result = scrub_text(
    "mail alice@example.com token ghp_…(fake)… ip 203.0.113.9",
    rules="all",       # "all" | "secrets" | "pii"
    redact_ip=False,   # IPv4 默认不脱敏
)
result.text            # 脱敏后的正文
result.counts          # 8 个类别各自的替换次数（含 0）
result.total           # 总替换次数
result.found           # total > 0
result.summary()       # {"counts": {...}}，与 --json-summary 完全一致
scrub_text(None)       # TypeError
scrub_text("x", rules="bogus")  # ValueError
```

库 API 不会读写文件、不会打印内容；映射表只存在于 `scrub_text` 调用期间的局部变量里，调用结束即释放，既不出现在 `ScrubResult` 中，也不会写入磁盘。

## 检测模式与边界（误报、漏报、可逆性）

### 不保证找全：漏报边界

`logscrub` 是**尽力而为的分享前体检**，不是完整的数据防泄漏（DLP）系统，**不保证找全所有秘密或个人数据**。以下情况当前版本**不会**或可能无法识别：

- 不在规则表里的密钥/隐私类型：AWS `AKIA…`、Slack、Google API key、Stripe `sk_live_…`/`rk_…`、Basic auth、Cookie/Session 头、SSH 私钥以外的凭据文件、数据库连接串中的其它形式、中文身份证号/银行卡号/姓名/地址、其它国家手机号、美国 SSN 等。
- 形状不符的 token：GitHub token 长度不对、`sk-` 后不足 20 位、JWT 不是三段或前两段不以 `eyJ` 开头、Bearer 凭据不足 16 位、URL 参数名不在白名单（例如 `code`、`state`、`username`，或大小写/分隔符变形到无法匹配的名字）。
- 被截断、混淆或拆分的秘密：跨多行拆开的 token、被 base64/URL 编码后再套一层的内容、加密内容、日志轮转/多行日志拼出来的片段、被插件改写过格式的 PEM（例如每行行首都有时间戳前缀、标签不匹配、非标准 armor、在 base64 行中间被截断）。
- 手机号仅匹配「恰好 11 位、`1[3-9]` 开头、前后非数字」的裸号码；`+86` 前缀、空格/连字符分隔写法、座机不匹配。邮箱要求带点的域名与至少 2 位字母 TLD（`user@localhost`、IP 字面量域名、国际化邮箱不匹配）。
- URL userinfo 只匹配带 `scheme://` 且含冒号的 `user:pass@`；无 scheme 的 `user:pass@host`、空密码、密码里未转义的 `@`、含 `/` `?` `#` 的密码不保证整体覆盖（后几种中邮件规则等其它规则可能只覆盖一部分，**不要依赖它**）。
- 默认不脱敏 IPv4（`--redact-ip` 才开）；`--rules secrets` 不处理 PII，`--rules pii` 不处理密钥，按组使用时要意识到另一组不会被处理。

### 误报边界

规则宁可在可疑时多遮一点，也不为“看起来干净”而放过；因此可能把无害内容换成占位符：

- 任何**形状符合**的字符串都会被当成秘密，即使它是文档示例、测试夹具或已吊销的假 token（仓库自己的测试数据就是例子）。
- 任何 11 位、`1[3-9]` 开头且前后非数字的数字串（如某些订单号、自增 ID、时间戳）会被当作手机号。
- 白名单参数名后的任何非空值（如 `?key=sort&token=example`）都会按 `url_secret` 处理；`sk-` 后接至少 20 位 token 字符的长标识、`Bearer ` 后接 16 位以上 token 字符的词组、`scheme://word:word@` 形状的串也可能被遮盖。
- 开启 `--redact-ip` 后，裸的四段式版本号（例如 `1.2.3.4`）与 IPv4 地址在形状上无法区分，会被当作 IP；带 `v` 前缀的 `v1.2.3.4` 不会被匹配。这也正是默认关闭它的原因。
- `git@github.com` 这类 SSH 远端里的邮箱形状会被当作邮箱；`/home/<user>/` 出现在 `file://` URL 或文本路径中会被遮盖，但前面紧邻字母数字的 Web 路由（如 `https://host/home/alice/`）不会。

误报只会降低可读性，不会泄漏原值；但请不要把脱敏后的等价占位符当作“这段文本原本就干净”的证据。

### 可逆性、映射与报告

- **输出不可逆地丢掉了原值**：占位符不是加密、不是哈希、没有任何可逆编码；工具不保存映射表，不提供 `--restore`，也不写审计文件。映射只存在于单次 `scrub_text` 调用的内存局部变量中。
- **但输出仍泄露结构信息**：相同原值得到相同编号（等价关系可见）、编号顺序反映首次出现顺序、`counts` 反映出现次数与类别。它不是匿名化（k-anonymity）或差分隐私。
- **报告与 JSON 只含计数**：不包含原值、原值片段、哈希或占位符正文。`--json-summary` 模式连脱敏正文都不打印。
- **输入文件默认绝不修改**；只有显式 `--output` 才写出新内容，且目标等于输入时直接报错退出 2。

### 不替代密钥轮换

如果某个密钥、口令、私钥或个人信息**已经可能外泄**（贴进过聊天、提交进过仓库、上传到过第三方、发过错日志），正确做法是**立即轮换/吊销该凭据并排查访问日志**，而不是只跑一遍 `logscrub`。`logscrub` 只是降低再次扩散风险的分享前卫生步骤：它找不全，也不判断某个值是否仍有效；脱敏后的文本再干净，也不能证明原凭据安全。处理真实事故时请遵循你所在组织的凭据轮换与安全响应流程。

## 上游

问题动机来自 2026-12-26「今日雷达」B 档项目 [`thedotmack/claude-mem`](https://github.com/thedotmack/claude-mem)（Apache-2.0，快照约 ★124,115；为 Agent 持久化会话/上下文记忆）：既然会话与上下文会被长期保存、再交给模型或外部，那么在交出日志/会话前先做隐私脱敏就是一个真实需求。本项目**只借用这一隐私保护动机**，没有复制上游的代码、提示词、数据或资产，与上游无隶属或合作关系；详细记录见 [`upstream.md`](upstream.md)。

## 许可

本项目采用 [MIT License](LICENSE)。运行时零第三方依赖；不包含任何上游代码或资产，因此不附带 Apache-2.0 的衍生代码声明。测试夹具均为合成假数据，不含真实凭据或个人信息。

## 原创

- 规则设计、单遍扫描引擎、稳定编号逻辑、CLI、测试与文档均为本项目原创实现，没有从上游仓库或其它脱敏工具复制代码、正则、提示词、测试向量或文档。
- 全部实现只依赖 Python 标准库（`re`、`argparse`、`json`、`dataclasses`、`pathlib`、`tempfile` 等），无生成代码、无第三方包、无网络调用。
- 测试包含 67 个 `unittest` 用例（库级 + 通过子进程调用真实 CLI），覆盖每类规则、稳定编号、换行保留、版本/URL 路由不误伤、规则组、IPv4 开关、退出码、`--check`、`--output`、`--json-summary`、输入错误，以及“报告与正文均不含原值”的端到端断言。

### 本地测试与 CI

```bash
python -m unittest discover -s tests -t . -v
```

GitHub Actions 工作流见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)：在 Ubuntu 与 Windows 上测试 Python 3.10、3.12、3.13；顶层 `permissions: contents: read`，任务 `timeout-minutes: 10`，并配置 `concurrency` 取消同分支旧运行；README 顶部与工作流 `name: CI` 对应 CI badge。
