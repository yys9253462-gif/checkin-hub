# 第三方组件与上游开源声明

本项目为独立封装的服务器自托管多平台自动签到总控台与一键安装器，免费开源，**并非任何上游作者或对应厂商的官方发布渠道，亦不代表上游作者立场**。

## 上游签到与登录引擎（全部遵循 MIT 开源协议）

本项目完整保留以下 6 个上游开源项目的版权声明与 MIT 许可协议原文（分别位于 `engine/UPSTREAM_LICENSE` 及 `engine/platforms/*/UPSTREAM_LICENSE`），仅在其外围提供本地网页管理界面、物理隔离保险库、多平台定时调度、日志脱敏解析、通知播报与服务器一键部署脚本：

1. **WorkBuddy 国内版 / 国际版引擎**
   - 组件位置：`engine/workbuddy_daily.py`、`engine/workbuddy_login.py`、`engine/workbuddy_intl_daily.py`、`engine/workbuddy_intl_login.py`
   - 上游仓库：https://github.com/L0NE-6/WorkBuddy-Daily（作者：`L0NE-6`，协议：MIT）
2. **商汤小浣熊签到与扫码登录引擎**
   - 组件位置：`engine/platforms/raccoon/raccoon_daily.py`、`engine/platforms/raccoon/raccoon_login.py`
   - 上游仓库：https://github.com/L0NE-6/Raccoon-Daily（作者：`L0NE-6`，协议：MIT）
   - 合规说明：对于需要官网人工滑块验证的每日积分活动，本面板仅做中性提醒并提供官网直达入口，绝不包含任何滑块或人机验证绕过逻辑。
3. **Qoder 国内版 / 国际版签到与设备授权引擎**
   - 组件位置：`engine/platforms/qoder/qoder_daily.py`、`engine/platforms/qoder/qoder_login.py`
   - 上游仓库：https://github.com/L0NE-6/Qoder-Daily（作者：`L0NE-6`，协议：MIT）
4. **MiniMax 编程版自动签到引擎**
   - 组件位置：`engine/platforms/minimax/minimax_daily.py`
   - 上游仓库：https://github.com/L0NE-6/MiniMax-Daily（版权署名：`L0NE-6`、`Minatoxiaohu`，协议：MIT）
5. **Trae 自动签到与只读积分监控引擎**
   - 组件位置：`engine/platforms/trae/trae_checkin.py`、`engine/platforms/trae/trae_credit_monitor.py`
   - 上游仓库：https://github.com/L0NE-6/Trae-AutoCheckin（作者：`L0NE-6`，协议：MIT）
6. **豆包工作纯接口每日奖励引擎**
   - 组件位置：`engine/platforms/doubaowork/doubaowork_daily.py`
   - 上游仓库：https://github.com/L0NE-6/DoubaoWork-Daily（作者：`L0NE-6`，协议：MIT）
   - 架构说明：本面板仅以纯接口模式运行该脚本，不启用也不依赖无头浏览器组件。

## 使用边界

严禁将本项目或上述任意上游引擎包装为付费资源、代挂服务、内部收费版或冒充上游官方渠道对外分发。

## 第三方运行依赖

- **HTTP 客户端库 `requests`**（Apache-2.0 许可协议）：用于发起各平台自动签到、网页授权登录、上游版本检查、网络探针与多渠道战报通知请求（含 `requests[socks]` 代理扩展支持）。
- **SOCKS 代理传输库 `PySocks`**（BSD-3-Clause 许可协议）：为 `requests` 提供 `socks5://`、`socks5h://`、`socks4://` 等 SOCKS 代理协议传输能力，用于 8 大平台独立网络分流与电报机器人通道代理。
