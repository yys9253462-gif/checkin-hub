# Checkin Hub · 多平台自动签到总控台

一款面向新手与自托管玩家的 **零容器极简一键搭建** 多平台自动签到网页总控台（前身为 `workbuddy-checkin-panel`，保留旧安装目录 `/opt/workbuddy-checkin-panel`、系统服务与快捷命令 `wbcheckin` 100% 向下兼容）。

现已统一纳管 **8 大平台物理隔离保险库**：**WorkBuddy 国内版**、**WorkBuddy 国际版**、**商汤小浣熊**、**Qoder 国内版**、**Qoder 国际版**、**MiniMax 编程版**、**Trae 自动签到**、**豆包工作**。支持北京时间 24 小时调度、离线扫码/网页设备授权、全平台 `Agent2API` 与 `Magpie` 凭据导出无损回导、统一网络与代理中心、右上角一键隐私模式、7 渠道推送及 **网页端一键安全升级面板**。

> **上游开源致谢**：底层 6 大签到引擎均源自原作者 `L0NE-6` 开源的 MIT 许可项目（[WorkBuddy-Daily](https://github.com/L0NE-6/WorkBuddy-Daily)、[Raccoon-Daily](https://github.com/L0NE-6/Raccoon-Daily)、[Qoder-Daily](https://github.com/L0NE-6/Qoder-Daily)、[MiniMax-Daily](https://github.com/L0NE-6/MiniMax-Daily)、[Trae-AutoCheckin](https://github.com/L0NE-6/Trae-AutoCheckin)、[DoubaoWork-Daily](https://github.com/L0NE-6/DoubaoWork-Daily)）。本项目为其外围独立封装的服务器管理总控台与交互式安装器，免费开源，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

---

## 一、一条命令交互式安装（复制粘贴回车即用）

在你的 Linux 服务器终端直接粘贴下面 **这一条命令** 回车（`root` 与普通 `sudo` 用户均可直接运行，脚本会自动处理权限并打开中文交互菜单）：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/yys9253462-gif/checkin-hub/main/install.sh)
```

国内服务器如果拉取较慢，直接换下面这一条高速镜像命令：

```bash
bash <(curl -fsSL https://cdn.jsdelivr.net/gh/yys9253462-gif/checkin-hub@main/install.sh)
```

> 极简提示：弹出菜单后 **直接按回车（默认选 `1`）** 就会全自动挑端口、装依赖、放行防火墙并给出登录网址和随机密码；装完后随时输入 **`wbcheckin`** 呼出管理菜单，后续更新可直接在网页左下角点 **「立即网页一键升级面板」**。

```text
╔══════════════════════════════════════════════════════════╗
║       Checkin Hub 多平台自动签到总控台 · 一键菜单        ║
║     零容器直装 · 8 大平台隔离 · 北京时间自动调度         ║
╚══════════════════════════════════════════════════════════╝
  1) 一键极速安装（推荐新手 · 无需域名，自动挑端口开箱即用）
  2) 一键安装并绑定域名（自动接入本机反代配免费加密证书）
  3) 自定义高级安装（自选端口、目录、公网/隧道模式、密码）
  4) 服务器环境自检（检查系统、可用端口与网络连通性）
  0) 退出菜单
```

<details>
<summary>使用 <code>curl | sudo bash</code> 或先下载再语法校验的安全写法（点击展开）</summary>

```bash
# 方式 1：管道直装（兼容普通 sudo 用户，脚本自动接管控制终端进入中文交互菜单）
curl -fsSL https://raw.githubusercontent.com/yys9253462-gif/checkin-hub/main/install.sh | sudo bash

# 方式 2：先落盘做语法校验，再运行交互菜单
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/yys9253462-gif/checkin-hub/main/install.sh \
  -o /tmp/wbcheckin.sh && bash -n /tmp/wbcheckin.sh && sudo bash /tmp/wbcheckin.sh
```

</details>

---

## 二、支持平台矩阵（8 大物理隔离槽位）

| 平台 | 标识 | 接入方式 | 独立代理 | 网关导出（支持双向无损回导） |
| :--- | :--- | :--- | :---: | :--- |
| **WorkBuddy 国内版** | `cn` | 网页一键设备授权 / 短信登录 / 10+ 格式导入 | 支持 | `Agent2API` + `Magpie`（`workbuddy`） |
| **WorkBuddy 国际版** | `intl` | 网页一键设备授权 / 7 种格式导入 | 支持 | `Agent2API` + `Magpie`（`workbuddy-ai`） |
| **商汤小浣熊** | `raccoon` | 离线微信扫码（新版 IAM）/ 网页回调 / 桌面 `auth.json` | 支持 | `Agent2API`（`raccoon`）+ 通用反代数组 |
| **Qoder 国内版** | `qoder_cn` | 网页设备授权 / 竖线行导入 | 支持 | `Agent2API`（`qoder`）+ `Magpie`（`qoder-cn`） |
| **Qoder 国际版** | `qoder_global` | 网页设备授权 / 竖线行导入 | 支持 | `Agent2API`（`qoder-intl`）+ `Magpie`（`qoder`） |
| **MiniMax 编程版** | `minimax` | 网页设备授权 / 桌面 `auth.json`（国内/国际自动识别） | 支持 | `Agent2API` + `Magpie`（自动区分 `.cn`/`.io` 防串区） |
| **Trae 自动签到** | `trae` | `TRAE_ACCOUNTS` JSON 与 ECDSA 设备密钥导入 | — | `Agent2API`（`trae`）+ `Magpie`（`trae-cn`） |
| **豆包工作** | `doubaowork` | Cookie 竖线行 / 环境变量导入 | 支持 | `Agent2API`（`doubaowork`） |

---

## 三、装完后怎么用？（打开网页 3 步搞定）

1. 用浏览器打开安装完成页给出的网址，输入初始随机密码登录（支持清透浅色 / 深曜暗色双主题，右上角自带全局「隐私模式」开关，快捷键 `P` 一键隐藏敏感账号）；
2. 点击左侧 **「账号与凭据」**，按顶部多平台切换条添加账号：
   - **WorkBuddy 国内版**：优先使用 **「网页一键授权登录」** 避开云服务器机房短信 `12155` 风控，也可短信登录或批量导入；
   - **WorkBuddy 国际版 / Qoder / MiniMax**：直接点击 **「网页一键授权登录」**；
   - **商汤小浣熊**：微信扫码或导入桌面 `auth.json`；海外机房若遇 `HTTP 403` 拦截，在左侧 **「网络与代理」** 绑定中国大陆出口线路即可一键穿透；
3. 回到 **「总览仪表盘」** 一键触发签到或查看 7 天内即将到期积分；在 **「定时与策略」** 按北京时间编排定时计划；在 **「推送与系统」** 配置电报机器人（Telegram）、企业微信、钉钉、`PushPlus`、`WxPusher`、`Bark` 或 `Server 酱` 战报通知。

---

## 四、日常运维：网页点按钮，或终端敲 `wbcheckin`

- **网页端直接升级面板与引擎**：点击左下角版本状态卡，即可一键检查并安全升级当前管理面板（独立脱钩系统单元原地热升、自动保留线上更高版本签到引擎不降级、健康探针不通过自动回滚）以及 6 大上游签到引擎。
- **终端一键运维大菜单**：随时在服务器输入：

```bash
wbcheckin
```

涵盖：查看状态与访问地址、实时日志、启停重启、修改端口与域名反代、重置管理员密码、原地热升级、SQLite 一致性热备份与恢复、生成脱敏排障体检报告、安全卸载（默认保留账号数据）。

---

## 五、核心亮点

- **零容器极简直装**：无需 Docker，仅需系统自带 Python 3.10+ 与轻量网络依赖 `requests`、`PySocks`（支持 HTTP / SOCKS5 代理），面板常驻内存仅约 `38 MB`，512 MB 低配小机也能长期稳跑。
- **8 大平台物理隔离**：WorkBuddy 双区独立库保持原路径兼容，其余 6 平台分存于 `data/platforms/<平台>/`（目录 `0700`、凭据 `0600`），轮换新令牌原子回写。
- **统一「网络与代理中心」**：可复用命名线路池（`0600` 加密存储、改一处级联生效）+ 8 平台与电报通道一屏分流总表 + 一键真实出口归属与目标接口 `403` 放行探针。
- **杜绝“死号假绿”与高危风控绕过**：严格逐账号解析执行回执，凭据失效强制标红预警并提供一键重登；遇官方人工滑块项合规提醒前往官网手动领取。
- **网页端防变砖脱钩自升级**：通过独立 `systemd-run` 瞬态单元脱离面板主进程升级，带语法门禁、高版本引擎自动保高、`flock` 防重入与失败自动回滚。

---

## 六、新手常见问题排查

| 遇到的现象 | 原因 | 解决办法 |
| :--- | :--- | :--- |
| 小浣熊扫码提示 `HTTP 403` 地区拦截 | 服务器在海外，被商汤网关按地域拒访 | 在左侧 **「网络与代理」** 新建中国大陆代理线路并绑定「商汤小浣熊」 |
| WorkBuddy 国内版报 `12155: 验证码请求频繁` | 云机房出口段触发腾讯短信风控 | 改用国内版弹窗中的 **「网页一键设备授权」**（微信扫码网页登录，彻底绕开短信风控） |
| 大陆服务器连 WorkBuddy 国际版超时 | 大陆机房无法直连 `workbuddy.ai` | 在 **「网络与代理」** 绑定海外代理线路给「WorkBuddy 国际版」并一键测通 |
| 装完浏览器打不开 `IP:端口` | 云厂商安全组未放行端口 | 在云后台【安全组】放行对应 TCP 端口，或直接用完成页给出的 `ssh -N -L` 隧道命令 |
| 忘记网页登录密码 | 初始密码未记下 | 终端输入 `wbcheckin` 选 `6) 重置网页管理员密码` |
| 绑域名提示 DNS 未指向本机 | 域名开了 Cloudflare 等 CDN 代理 | 交互提问「是否套了 CDN 代理」选 `y`（命令行加 `--skip-dns-check`） |

---

## 七、高级非交互命令速查（自动化 / 批量部署）

```bash
# 仅预演全部步骤（零副作用，不改系统与文件）
curl -fsSL https://raw.githubusercontent.com/yys9253462-gif/checkin-hub/main/install.sh | bash -s -- --dry-run --yes --port auto

# 全自动静默安装（自动避让空闲端口，不绑域名）
curl -fsSL https://raw.githubusercontent.com/yys9253462-gif/checkin-hub/main/install.sh | sudo bash -s -- --yes --port auto

# 全自动安装并绑定域名（自动复用本机 Caddy 签发 HTTPS；套 CDN 加 --skip-dns-check）
curl -fsSL https://raw.githubusercontent.com/yys9253462-gif/checkin-hub/main/install.sh | sudo bash -s -- --yes --domain checkin.example.com --port auto

# 常用运维子命令
wbcheckin --status
wbcheckin --diagnose
wbcheckin --upgrade --yes
wbcheckin --backup /root/my-backup.tar.gz
wbcheckin --restore /root/my-backup.tar.gz --yes
wbcheckin --reset-password
wbcheckin --uninstall --yes --purge
```

---

## 八、安全与许可声明

- 全部账号凭据与代理密钥均保存在服务器本地 `/opt/workbuddy-checkin-panel/data`（目录 `0700`、凭据 `0600`），界面与日志默认脱敏，不向任何第三方上传密钥。
- 本项目遵循 [MIT 开源许可协议](LICENSE)；底层 6 大签到引擎均遵循原作者 `L0NE-6` 的 MIT 协议，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
