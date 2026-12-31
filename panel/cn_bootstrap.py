# -*- coding: utf-8 -*-
"""WorkBuddy 国内版引擎安全代理启动包装器：零改动上游源码，仅对官方业务域名精准注入代理。"""

import os
import runpy
import sys
import urllib.parse
from pathlib import Path

import requests

# 仅对国内版 WorkBuddy 官方业务域名（含小程序活动云端沙箱域名）注入代理，绝不拦截本机 127.0.0.1 与第三方通知回调
CN_PROXY_ALLOWED_SUFFIXES = (
    "workbuddy.cn",
    "codebuddy.cn",
    "copilot.tencent.com",
    "acc-1258344699.cos.accelerate.myqcloud.com",
    "workbuddy.agentos-worker.net",
)


def _install_cn_proxy_hook(proxy_url: str) -> None:
    """覆盖上游 workbuddy_daily.py 硬编码的 trust_env=False，仅向官方业务请求注入代理。"""
    clean = str(proxy_url or "").strip()
    if not clean:
        return
    orig_request = requests.Session.request

    def _wrapped_request(self, method, url, *args, **kwargs):
        try:
            host = (urllib.parse.urlsplit(str(url)).hostname or "").lower()
        except Exception:
            host = ""
        if host and any(host == suf or host.endswith("." + suf) for suf in CN_PROXY_ALLOWED_SUFFIXES):
            if not kwargs.get("proxies"):
                kwargs["proxies"] = {"http": clean, "https": clean}
        return orig_request(self, method, url, *args, **kwargs)

    requests.Session.request = _wrapped_request


def main() -> int:
    script_raw = os.environ.get("WBPANEL_CN_SCRIPT", "").strip()
    proxy_url = os.environ.get("WBPANEL_CN_PROXY", "").strip()
    if not script_raw:
        print("错误：缺少国内版引擎路径 WBPANEL_CN_SCRIPT", flush=True)
        return 2
    script_path = Path(script_raw).resolve()
    if not script_path.is_file():
        print(f"错误：找不到国内版引擎文件：{script_path}", flush=True)
        return 2

    _install_cn_proxy_hook(proxy_url)

    # 透传除包装器自身外的全部原始命令行参数给上游 workbuddy_daily.py
    sys.argv = [str(script_path)] + sys.argv[1:]
    try:
        runpy.run_path(str(script_path), run_name="__main__")
        return 0
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        print(str(code), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
