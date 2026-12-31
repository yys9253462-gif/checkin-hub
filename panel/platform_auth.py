# -*- coding: utf-8 -*-
"""新平台交互登录与单账号续期辅助：内置零依赖纯 Python 二维码 SVG、小浣熊扫码/回调、Qoder 与 MiniMax 设备流授权。"""

import base64
import hashlib
import json
import os
import secrets
import time
import urllib.parse
import uuid
from pathlib import Path

import requests


# ══════════════════ 零依赖纯 Python ISO/IEC 18004 QR Code (Byte Mode, ECC-L, V1~V10) ══════════════════

# (版本号, 总数据码字, 每块数据码字元组, 每块纠错码字数, 校正图形中心坐标)
_QR_SPECS_L = {
    1: (19, (19,), 7, ()),
    2: (34, (34,), 10, (6, 18)),
    3: (55, (55,), 15, (6, 22)),
    4: (80, (80,), 20, (6, 26)),
    5: (108, (108,), 26, (6, 30)),
    6: (136, (68, 68), 18, (6, 34)),
    7: (156, (78, 78), 20, (6, 22, 38)),
    8: (194, (97, 97), 24, (6, 24, 42)),
    9: (232, (116, 116), 30, (6, 26, 46)),
    10: (274, (68, 68, 69, 69), 18, (6, 28, 50)),
}

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x_gf = 1
for _i in range(255):
    _GF_EXP[_i] = _x_gf
    _GF_LOG[_x_gf] = _i
    _x_gf <<= 1
    if _x_gf & 0x100:
        _x_gf ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, root)
        poly = nxt
    return poly


def _rs_remainder(data: list, ecc_len: int) -> list:
    gen = _rs_generator(ecc_len)
    rem = list(data) + [0] * ecc_len
    for i in range(len(data)):
        factor = rem[i]
        if factor != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], factor)
    return rem[len(data):]


def _bch_format_bits(ecc_bits: int, mask_id: int) -> int:
    data = ((ecc_bits & 0x3) << 3) | (mask_id & 0x7)
    rem = data << 10
    for bit in range(14, 9, -1):
        if rem & (1 << bit):
            rem ^= 0x537 << (bit - 10)
    return ((data << 10) | rem) ^ 0x5412


def _bch_version_bits(version: int) -> int:
    rem = version << 12
    for bit in range(17, 11, -1):
        if rem & (1 << bit):
            rem ^= 0x1F25 << (bit - 12)
    return (version << 12) | rem


def encode_qr_matrix(text: str) -> list:
    """将 UTF-8 字符串编码为标准 ISO/IEC 18004 二维码布尔矩阵（ECC-L，支持最多 271 字节）。"""
    raw = str(text or "").encode("utf-8")
    version = None
    for ver in range(1, 11):
        cap_cw, _, _, _ = _QR_SPECS_L[ver]
        header_bits = 4 + (8 if ver <= 9 else 16)
        max_bytes = (cap_cw * 8 - header_bits) // 8
        if len(raw) <= max_bytes:
            version = ver
            break
    if version is None:
        raise ValueError("二维码内容超出 V10 容量上限")

    total_data_cw, block_lens, ecc_per_block, align_centers = _QR_SPECS_L[version]

    # 1. 组装数据比特流（Byte 模式 0100）
    bits = []
    def _push(val: int, width: int):
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _push(0b0100, 4)
    _push(len(raw), 8 if version <= 9 else 16)
    for b in raw:
        _push(b, 8)
    cap_bits = total_data_cw * 8
    _push(0, min(4, cap_bits - len(bits)))
    while len(bits) % 8 != 0:
        bits.append(0)
    data_cw = []
    for i in range(0, len(bits), 8):
        byte_val = 0
        for b in bits[i : i + 8]:
            byte_val = (byte_val << 1) | b
        data_cw.append(byte_val)
    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_bytes[pad_idx & 1])
        pad_idx += 1

    # 2. 分块计算 Reed-Solomon 纠错码并交织
    data_blocks = []
    ecc_blocks = []
    pos = 0
    for blen in block_lens:
        blk = data_cw[pos : pos + blen]
        pos += blen
        data_blocks.append(blk)
        ecc_blocks.append(_rs_remainder(blk, ecc_per_block))

    interleaved = []
    max_d = max(block_lens)
    for i in range(max_d):
        for blk in data_blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    for i in range(ecc_per_block):
        for eblk in ecc_blocks:
            interleaved.append(eblk[i])

    # 3. 构造基础功能图形矩阵（None = 未填数据区）
    size = 17 + 4 * version
    grid = [[None] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, dark: bool):
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = bool(dark)
            is_func[r][c] = True

    def _place_finder(top: int, left: int):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (dr in (0, 6) or dc in (0, 6)) or (2 <= dr <= 4 and 2 <= dc <= 4)
                else:
                    dark = False
                _set_func(r, c, dark)

    _place_finder(0, 0)
    _place_finder(0, size - 7)
    _place_finder(size - 7, 0)

    # 定位定时线
    for i in range(8, size - 8):
        _set_func(6, i, i % 2 == 0)
        _set_func(i, 6, i % 2 == 0)

    # 校正图形（避开三个定位图形）
    for cr in align_centers:
        for cc in align_centers:
            if (cr <= 8 and cc <= 8) or (cr <= 8 and cc >= size - 9) or (cr >= size - 9 and cc <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    _set_func(cr + dr, cc + dc, dark)

    # 预留格式信息区 + 固定暗模块
    for i in range(9):
        if i != 6:
            _set_func(8, i, False)
            _set_func(i, 8, False)
    for i in range(8):
        _set_func(8, size - 1 - i, False)
        _set_func(size - 1 - i, 8, False)
    _set_func(size - 8, 8, True)

    # V7+ 写入 18 位版本信息
    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            bit_val = bool((vbits >> i) & 1)
            a, b = i // 3, i % 3
            _set_func(size - 11 + b, a, bit_val)
            _set_func(a, size - 11 + b, bit_val)

    # 4. 蛇形填充数据比特
    bit_stream = []
    for cw in interleaved:
        for shift in range(7, -1, -1):
            bit_stream.append(bool((cw >> shift) & 1))
    b_idx = 0
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[r][c]:
                    grid[r][c] = bit_stream[b_idx] if b_idx < len(bit_stream) else False
                    b_idx += 1
        up = not up
        col -= 2

    # 5. 应用标准掩码 0~7 并按均衡与连块惩罚选取最佳掩码
    def _mask_cond(m: int, r: int, c: int) -> bool:
        if m == 0:
            return (r + c) % 2 == 0
        if m == 1:
            return r % 2 == 0
        if m == 2:
            return c % 3 == 0
        if m == 3:
            return (r + c) % 3 == 0
        if m == 4:
            return ((r // 2) + (c // 3)) % 2 == 0
        if m == 5:
            return ((r * c) % 2) + ((r * c) % 3) == 0
        if m == 6:
            return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0

    def _apply_format(mat: list, mask_id: int) -> None:
        # ECC Level L 对应编码 01
        fbits = _bch_format_bits(0b01, mask_id)
        for i in range(6):
            mat[8][i] = bool((fbits >> (14 - i)) & 1)
        mat[8][7] = bool((fbits >> 8) & 1)
        mat[8][8] = bool((fbits >> 7) & 1)
        mat[7][8] = bool((fbits >> 6) & 1)
        for i in range(6):
            mat[5 - i][8] = bool((fbits >> (5 - i)) & 1)
        for i in range(8):
            mat[8][size - 1 - i] = bool((fbits >> i) & 1)
        for i in range(7):
            mat[size - 7 + i][8] = bool((fbits >> (14 - i)) & 1)

    def _penalty(mat: list) -> int:
        score = 0
        dark_cnt = 0
        for r in range(size):
            run_c = 1
            for c in range(size):
                if mat[r][c]:
                    dark_cnt += 1
                if c > 0:
                    if mat[r][c] == mat[r][c - 1]:
                        run_c += 1
                    else:
                        if run_c >= 5:
                            score += run_c - 2
                        run_c = 1
            if run_c >= 5:
                score += run_c - 2
        for c in range(size):
            run_r = 1
            for r in range(1, size):
                if mat[r][c] == mat[r - 1][c]:
                    run_r += 1
                else:
                    if run_r >= 5:
                        score += run_r - 2
                    run_r = 1
            if run_r >= 5:
                score += run_r - 2
        for r in range(size - 1):
            for c in range(size - 1):
                v = mat[r][c]
                if v == mat[r][c + 1] == mat[r + 1][c] == mat[r + 1][c + 1]:
                    score += 3
        ratio = abs((dark_cnt * 100) / (size * size) - 50)
        score += int(ratio // 5) * 10
        return score

    best_mat = None
    best_score = 10**9
    for mask_id in range(8):
        cand = [
            [
                (not grid[r][c]) if (not is_func[r][c] and _mask_cond(mask_id, r, c)) else bool(grid[r][c])
                for c in range(size)
            ]
            for r in range(size)
        ]
        _apply_format(cand, mask_id)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_mat = cand
    return best_mat


def render_qr_svg(text: str, quiet: int = 3) -> str:
    """生成清晰零外链标准 SVG 二维码（严格符合内容安全策略）。"""
    mat = encode_qr_matrix(text)
    n = len(mat)
    full = n + quiet * 2
    rects = []
    for r, row in enumerate(mat):
        for c, dark in enumerate(row):
            if dark:
                rects.append(f"M{c + quiet},{r + quiet}h1v1h-1z")
    path_d = "".join(rects)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {full} {full}" '
        f'width="220" height="220" shape-rendering="crispEdges">'
        f'<rect width="{full}" height="{full}" fill="#ffffff"/>'
        f'<path d="{path_d}" fill="#0f172a"/>'
        f"</svg>"
    )


def render_qr_data_uri(text: str) -> str:
    svg_bytes = render_qr_svg(text).encode("utf-8")
    return "data:image/svg+xml;base64," + base64.b64encode(svg_bytes).decode("ascii")


# ══════════════════ 商汤小浣熊：微信扫码 / 网页回调 / 续期 ══════════════════

RACCOON_ORIGIN = "https://xiaohuanxiong.com"
RACCOON_AUTH_BASE = RACCOON_ORIGIN + "/api/web/auth/v1"
RACCOON_IAM_BASE = RACCOON_ORIGIN + "/api/iam/v1"
RACCOON_WEB_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
)


def _raccoon_iam_headers(token: str = "") -> dict:
    h = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Accept-Language": "zh-Hans",
        "Origin": RACCOON_ORIGIN,
        "Referer": RACCOON_ORIGIN + "/login",
        "User-Agent": RACCOON_WEB_UA,
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _raccoon_headers(token: str = "", org_code: str = "") -> dict:
    h = {
        "Accept": "application/json",
        "X-Client-Name": "raccoon-work",
        "X-Client-Platform": "desktop-windows",
        "X-Client-Version": "v1.1.5",
        "X-Raccoon-Language": "zh",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    if org_code and org_code != "personal":
        h["X-Org-Code"] = org_code
    return h


def _raccoon_session(proxy: str = "") -> requests.Session:
    """构造商汤小浣熊独立请求会话，显式隔离系统代理环境变量并按需注入平台专属代理。"""
    sess = requests.Session()
    sess.trust_env = False
    clean_proxy = str(proxy or "").strip()
    if clean_proxy:
        sess.proxies = {"http": clean_proxy, "https": clean_proxy}
    return sess


def _is_raccoon_geo_blocked(resp: requests.Response, payload: dict) -> bool:
    """识别商汤火山引擎网关对海外出口 IP 的 403 地区拦截（空体或系统拦截响应头，无业务错误码）。"""
    if resp.status_code != 403:
        return False
    if isinstance(payload, dict) and payload.get("code") is not None:
        return False
    if resp.headers.get("X-TT-System-Error") or resp.headers.get("Proxy-Status"):
        return True
    return not bool(payload)


def _raccoon_geo_block_message(scene: str = "登录") -> str:
    return (
        f"商汤小浣熊{scene}接口拒绝访问（HTTP 403，海外机房出口 IP 触发地区拦截）："
        "请先在小浣熊「运行与代理配置」中填入中国大陆代理，"
        "或点击「导入 小浣熊 凭据」直接上传电脑端 ~/.office-raccoon/agent/config/auth.json"
    )


def _format_raccoon_net_error(exc: Exception, has_proxy: bool = False) -> str:
    if isinstance(exc, requests.exceptions.SSLError):
        return "安全传输证书校验失败，请检查代理链路是否存在中间人拦截或核对服务器系统时间"
    if isinstance(exc, requests.exceptions.ProxyError):
        return "小浣熊代理连接失败，请核对代理地址、端口或鉴权信息"
    if isinstance(exc, requests.Timeout):
        return "请求商汤小浣熊超时，请检查网络或代理连通性"
    if has_proxy and isinstance(exc, requests.ConnectionError):
        return "通过小浣熊代理连接商汤接口失败，请确认代理可用且出口为中国大陆"
    return f"连接商汤小浣熊接口失败（{type(exc).__name__}）"


def start_raccoon_qr_login(proxy: str = "") -> dict:
    """向商汤小浣熊新版统一认证接口申请扫码会话（服务端下发 qr-... 码，微信扫码可直接激活）。"""
    clean_proxy = str(proxy or "").strip()
    try:
        with _raccoon_session(clean_proxy) as sess:
            resp = sess.post(
                RACCOON_IAM_BASE + "/auth/mp/qrcode",
                headers=_raccoon_iam_headers(),
                json={},
                timeout=15,
            )
            try:
                payload = resp.json() if resp.content else {}
            except Exception:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
    except Exception as exc:
        return {
            "ok": False,
            "message": f"申请商汤小浣熊登录二维码失败：{_format_raccoon_net_error(exc, has_proxy=bool(clean_proxy))}",
        }

    if _is_raccoon_geo_blocked(resp, payload):
        return {
            "ok": False,
            "blocked": True,
            "message": _raccoon_geo_block_message("创建二维码"),
        }
    if resp.status_code >= 400:
        err_msg = str(payload.get("message") or payload.get("msg") or f"HTTP {resp.status_code}").strip()
        return {"ok": False, "message": f"商汤小浣熊建码接口返回异常（{err_msg}）"}

    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    code = str(data.get("qrcode_code") or "").strip()
    scan_path = str(data.get("scan_path") or "/login/mp").strip()
    if not code or not scan_path.startswith("/") or scan_path.startswith("//"):
        err_msg = str(payload.get("message") or payload.get("msg") or "响应缺少 qrcode_code").strip()
        return {"ok": False, "message": f"商汤小浣熊未返回有效登录二维码（{err_msg}）"}

    expires_in = int(data.get("expires_in") or 300)
    query = urllib.parse.urlencode({
        "code": code,
        "appname": "商汤小浣熊",
        "source": "platform",
    })
    url = f"{RACCOON_ORIGIN}{scan_path}?{query}"
    return {
        "ok": True,
        "auth_mode": "qr",
        "qr_protocol": "iam_v1",
        "qrcode_code": code,
        "qr_url": url,
        "qr_data_uri": render_qr_data_uri(url),
        "expires_in": max(60, min(expires_in, 1800)),
        "message": "请使用微信扫一扫下方二维码并确认登录「商汤小浣熊」",
    }


def _confirm_raccoon_iam_session(sess: requests.Session, access_token: str) -> str:
    """新版 IAM 扫码拿到令牌后自动触发 /api/web/auth/v1/iam/confirm 激活业务会话，并尝试读取组织身份。"""
    org = ""
    try:
        sess.post(
            RACCOON_AUTH_BASE + "/iam/confirm",
            headers=_raccoon_iam_headers(token=access_token),
            json={},
            timeout=12,
        )
    except Exception:
        pass
    try:
        r_info = sess.get(
            RACCOON_AUTH_BASE + "/user_info",
            headers=_raccoon_headers(token=access_token),
            timeout=12,
        )
        info_pay = r_info.json() if r_info.content else {}
        info_d = info_pay.get("data") if isinstance(info_pay.get("data"), dict) else info_pay
        cand = str((info_d or {}).get("officeIdentity") or (info_d or {}).get("office_identity") or (info_d or {}).get("code_identity") or "").strip()
        if cand and cand != "personal":
            org = cand
    except Exception:
        pass
    return org


def poll_raccoon_qr_login(qrcode_code: str, proxy: str = "", protocol: str = "") -> dict:
    clean_code = str(qrcode_code or "").strip()
    clean_proxy = str(proxy or "").strip()
    use_iam = (str(protocol or "").strip().lower() == "iam_v1") or clean_code.startswith("qr-")
    endpoint = (RACCOON_IAM_BASE + "/auth/mp/qrcode/login") if use_iam else (RACCOON_AUTH_BASE + "/login_with_qrcode_code")
    req_headers = _raccoon_iam_headers() if use_iam else _raccoon_headers()
    try:
        with _raccoon_session(clean_proxy) as sess:
            resp = sess.post(
                endpoint,
                headers=req_headers,
                json={"qrcode_code": clean_code},
                timeout=15,
            )
            try:
                payload = resp.json() if resp.content else {}
            except Exception:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}

            if _is_raccoon_geo_blocked(resp, payload):
                return {
                    "ok": False,
                    "status": "error",
                    "blocked": True,
                    "message": _raccoon_geo_block_message("扫码轮询"),
                }
            if resp.status_code >= 400:
                err_msg = str(payload.get("msg") or payload.get("message") or f"HTTP {resp.status_code}").strip()
                return {
                    "ok": False,
                    "status": "error",
                    "message": f"商汤小浣熊扫码状态查询失败（{err_msg}）",
                }

            data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            status = str(data.get("status") or "").strip().lower()
            if status == "success" and data.get("access_token"):
                at = str(data.get("access_token") or "").strip()
                rt = str(data.get("refresh_token") or "").strip()
                org = str(data.get("officeIdentity") or data.get("office_identity") or "").strip()
                if org == "personal":
                    org = ""
                if use_iam:
                    confirmed_org = _confirm_raccoon_iam_session(sess, at)
                    if not org and confirmed_org:
                        org = confirmed_org
                return {
                    "ok": True,
                    "status": "done",
                    "access_token": at,
                    "refresh_token": rt,
                    "office_identity": org,
                    "message": "微信扫码确认成功",
                }
            if status == "canceled":
                return {"ok": True, "status": "expired", "message": "二维码已过期或已取消，请重新生成二维码"}
            if status == "logging":
                return {"ok": True, "status": "logging", "message": "已扫码，请在微信客户端点击确认登录"}
            return {"ok": True, "status": "pending", "message": "等待微信扫码..."}
    except Exception as exc:
        if isinstance(exc, requests.exceptions.ProxyError) or (clean_proxy and isinstance(exc, requests.ConnectionError)):
            return {
                "ok": False,
                "status": "error",
                "message": _format_raccoon_net_error(exc, has_proxy=bool(clean_proxy)),
            }
        return {"ok": True, "status": "pending", "message": f"等待微信扫码确认（网络重试中：{type(exc).__name__}）"}


def start_raccoon_web_login() -> dict:
    state = uuid.uuid4().hex
    query = urllib.parse.urlencode({
        "login_source": "desktop",
        "appname": "办公小浣熊客户端",
        "state": state,
    })
    return {
        "ok": True,
        "auth_mode": "web",
        "state": state,
        "authorize_url": f"{RACCOON_ORIGIN}/code/authorize?{query}",
        "message": "请打开授权链接登录，然后复制浏览器跳转的 office-raccoon://auth/callback?... 地址粘贴回来",
    }


def exchange_raccoon_web_callback(callback_url: str, expected_state: str, proxy: str = "") -> dict:
    parsed = urllib.parse.urlsplit(str(callback_url or "").strip())
    if parsed.scheme != "office-raccoon" or (parsed.hostname or "").lower() != "auth" or parsed.path != "/callback":
        return {"ok": False, "message": "回调地址格式不正确，应以 office-raccoon://auth/callback? 开头"}
    qs = urllib.parse.parse_qs(parsed.query)
    code = (qs.get("code") or [""])[0].strip()
    state = (qs.get("state") or [""])[0].strip()
    if not code:
        return {"ok": False, "message": "回调地址缺少授权码 code"}
    if expected_state and state != expected_state:
        return {"ok": False, "message": "回调 state 与本次会话不匹配，请重新发起授权"}
    clean_proxy = str(proxy or "").strip()
    try:
        headers = _raccoon_headers()
        headers["Content-Type"] = "application/json"
        with _raccoon_session(clean_proxy) as sess:
            resp = sess.post(
                RACCOON_AUTH_BASE + "/login_with_authorization_code",
                headers=headers,
                json={"authorization_code": code},
                timeout=20,
            )
            try:
                payload = resp.json() if resp.content else {}
            except Exception:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
    except Exception as exc:
        return {"ok": False, "message": f"兑换登录态失败：{_format_raccoon_net_error(exc, has_proxy=bool(clean_proxy))}"}

    if _is_raccoon_geo_blocked(resp, payload):
        return {"ok": False, "blocked": True, "message": _raccoon_geo_block_message("回调兑换")}

    biz = payload.get("code")
    if biz == 200035:
        return {"ok": False, "message": "授权码已过期或被重复使用，请重新发起网页授权"}
    if biz not in (0, None) or resp.status_code >= 400:
        msg = payload.get("msg") or payload.get("message") or f"HTTP {resp.status_code}"
        return {"ok": False, "message": f"换取小浣熊登录态失败：{msg}"}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    at = str(data.get("access_token") or data.get("accessToken") or "").strip()
    rt = str(data.get("refresh_token") or data.get("refreshToken") or "").strip()
    org = str(data.get("officeIdentity") or data.get("office_identity") or "").strip()
    if org == "personal":
        org = ""
    if not at:
        return {"ok": False, "message": "换取响应缺少 access_token"}
    return {
        "ok": True,
        "access_token": at,
        "refresh_token": rt,
        "office_identity": org,
        "message": "小浣熊网页授权兑换成功",
    }


def refresh_raccoon_credential(refresh_token: str, proxy: str = "") -> dict:
    rt = str(refresh_token or "").strip()
    if not rt:
        return {"ok": False, "message": "该账号未保存 refresh_token，无法自动续期，请重新微信扫码登录"}
    clean_proxy = str(proxy or "").strip()
    try:
        with _raccoon_session(clean_proxy) as sess:
            resp = sess.post(
                RACCOON_AUTH_BASE + "/refresh",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                json={"refresh_token": rt},
                timeout=20,
            )
            try:
                payload = resp.json() if resp.content else {}
            except Exception:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
    except Exception as exc:
        return {"ok": False, "message": f"小浣熊续期失败：{_format_raccoon_net_error(exc, has_proxy=bool(clean_proxy))}"}
    if _is_raccoon_geo_blocked(resp, payload):
        return {"ok": False, "blocked": True, "message": _raccoon_geo_block_message("续期")}
    code = payload.get("code")
    if resp.status_code in (401, 403) or code == 200003:
        return {"ok": False, "message": "刷新令牌已失效，请重新微信扫码登录"}
    if resp.status_code != 200 or code not in (0, None):
        return {"ok": False, "message": f"续期失败：{payload.get('message') or payload.get('msg') or resp.status_code}"}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    at = str(data.get("access_token") or "").strip()
    new_rt = str(data.get("refresh_token") or "").strip() or rt
    if not at:
        return {"ok": False, "message": "续期响应缺少 access_token"}
    return {"ok": True, "access_token": at, "refresh_token": new_rt, "message": "小浣熊令牌续期成功"}


# ══════════════════ Qoder 国内版 / 国际版：网页设备授权与续期 ══════════════════

QODER_REGIONS = {
    "qoder_cn": {"web": "https://qoder.com.cn", "open_api": "https://openapi.qoder.com.cn", "label": "中国版"},
    "qoder_global": {"web": "https://qoder.com", "open_api": "https://openapi.qoder.sh", "label": "国际版"},
}


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _load_or_create_qoder_machine_id(state_dir: Path) -> str:
    mid_file = state_dir / "qoder_machine_id"
    try:
        if mid_file.exists():
            val = mid_file.read_text(encoding="utf-8").strip()
            if val:
                return val
    except Exception:
        pass
    val = str(uuid.uuid4())
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        mid_file.write_text(val, encoding="utf-8")
    except Exception:
        pass
    return val


def start_qoder_device_login(platform_id: str, state_dir: Path) -> dict:
    region = QODER_REGIONS.get(platform_id)
    if not region:
        return {"ok": False, "message": f"不支持的 Qoder 版区：{platform_id}"}
    verifier = _b64url(os.urandom(32))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    nonce = uuid.uuid4().hex
    machine_id = _load_or_create_qoder_machine_id(state_dir)
    auth_url = f"{region['web']}/device/selectAccounts?" + urllib.parse.urlencode({
        "challenge": challenge,
        "challenge_method": "S256",
        "machine_id": machine_id,
        "nonce": nonce,
    })
    poll_url = f"{region['open_api']}/api/v1/deviceToken/poll?" + urllib.parse.urlencode({
        "nonce": nonce,
        "verifier": verifier,
        "challenge_method": "S256",
    })
    return {
        "ok": True,
        "auth_mode": "oauth",
        "authorize_url": auth_url,
        "poll_url": poll_url,
        "expires_in": 300,
        "message": f"请在浏览器打开 Qoder {region['label']}授权页并点击确认授权",
    }


def poll_qoder_device_login(poll_url: str, proxy: str = "") -> dict:
    headers = {"Cosy-Version": "1.0.1", "Cosy-ClientType": "5", "User-Agent": "qoder-local-proxy"}
    kwargs = {"headers": headers, "timeout": 15}
    if proxy:
        kwargs["proxies"] = {"http": proxy, "https": proxy}
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.get(poll_url, **kwargs)
    except requests.exceptions.SSLError:
        return {"ok": False, "status": "error", "message": "Qoder 授权接口安全证书校验失败，请检查代理或系统根证书"}
    except Exception as exc:
        return {"ok": True, "status": "pending", "message": f"等待授权确认（网络波动：{type(exc).__name__}）"}

    if resp.status_code in (202, 404):
        return {"ok": True, "status": "pending", "message": "等待在浏览器中点击确认授权..."}
    try:
        payload = resp.json()
    except Exception:
        payload = {}
    if resp.status_code >= 400:
        msg = payload.get("message") or payload.get("errorMessage") or payload.get("msg") or f"HTTP {resp.status_code}"
        return {"ok": False, "status": "error", "message": f"Qoder 授权失败：{msg}"}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    token = str(data.get("token") or data.get("access_token") or data.get("device_token") or "").strip()
    if not token:
        code = payload.get("code")
        if code not in (None, 0, "0"):
            return {"ok": False, "status": "error", "message": f"Qoder 授权失败：{payload.get('msg') or payload.get('message') or code}"}
        return {"ok": True, "status": "pending", "message": "等待在浏览器中点击确认授权..."}
    return {
        "ok": True,
        "status": "done",
        "access_token": token,
        "refresh_token": str(data.get("refresh_token") or data.get("refreshToken") or "").strip(),
        "uid": str(data.get("user_id") or data.get("userId") or "").strip(),
        "message": "Qoder 设备授权成功",
    }


def refresh_qoder_credential(platform_id: str, access_token: str, refresh_token: str, proxy: str = "") -> dict:
    region = QODER_REGIONS.get(platform_id)
    if not region:
        return {"ok": False, "message": "未知 Qoder 版区"}
    rt = str(refresh_token or "").strip()
    if not rt:
        return {"ok": False, "message": "该账号未保存刷新令牌，请重新进行网页设备授权"}
    path = "/api/v1/jobToken/refresh" if rt.startswith("jrt-") else "/api/v1/deviceToken/refresh"
    url = region["open_api"] + path
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Cosy-Version": "1.0.1",
        "Cosy-ClientType": "5",
        "User-Agent": "qoder-local-proxy",
    }
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    kwargs = {"headers": headers, "json": {"refresh_token": rt}, "timeout": 20}
    if proxy:
        kwargs["proxies"] = {"http": proxy, "https": proxy}
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.post(url, **kwargs)
            payload = resp.json() if resp.content else {}
    except requests.exceptions.SSLError:
        return {"ok": False, "message": "Qoder 续期接口安全证书校验失败，请检查代理或服务器系统根证书"}
    except Exception as exc:
        return {"ok": False, "message": f"Qoder 续期请求失败：{exc}"}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    new_at = str(data.get("token") or data.get("access_token") or data.get("device_token") or "").strip()
    new_rt = str(data.get("refresh_token") or data.get("refreshToken") or "").strip() or rt
    if resp.status_code != 200 or not new_at:
        msg = payload.get("message") or payload.get("msg") or f"HTTP {resp.status_code}"
        return {"ok": False, "message": f"Qoder 令牌续期失败：{msg}"}
    return {
        "ok": True,
        "access_token": new_at,
        "refresh_token": new_rt,
        "uid": str(data.get("user_id") or data.get("userId") or "").strip(),
        "message": "Qoder 令牌续期成功",
    }


# ══════════════════ MiniMax 编程版：设备授权流（国内/国际双站） ══════════════════

def _minimax_endpoints(site: str) -> dict:
    is_global = str(site or "cn").strip().lower() in ("global", "intl", "en", "io")
    if is_global:
        return {
            "site": "global",
            "device": "https://account.minimax.io/oauth2/device/code",
            "token": "https://account.minimax.io/oauth2/token",
            "label": "国际站 (.io)",
        }
    return {
        "site": "cn",
        "device": "https://account.minimax.cn/oauth2/device/code",
        "token": "https://account.minimax.cn/oauth2/token",
        "label": "国内站 (.cn)",
    }


def start_minimax_device_login(site: str = "cn", proxy: str = "") -> dict:
    ep = _minimax_endpoints(site)
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    kwargs = {
        "data": {
            "client_id": "mcode-public",
            "scope": "agent.default",
            "audience": "agent-backend",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        "headers": {"Accept": "application/json"},
        "timeout": 20,
    }
    if proxy:
        kwargs["proxies"] = {"http": proxy, "https": proxy}
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.post(ep["device"], **kwargs)
            body = resp.json() if resp.content else {}
    except Exception as exc:
        return {"ok": False, "message": f"申请 MiniMax 设备授权码失败：{exc}"}

    device_code = str(body.get("device_code") or "").strip()
    user_code = str(body.get("user_code") or "").strip()
    verify_uri = str(body.get("verification_uri_complete") or body.get("verification_uri") or "").strip()
    if resp.status_code != 200 or not device_code or not verify_uri:
        return {"ok": False, "message": f"MiniMax 授权接口响应异常（HTTP {resp.status_code}）"}
    return {
        "ok": True,
        "auth_mode": "oauth",
        "site": ep["site"],
        "authorize_url": verify_uri,
        "user_code": user_code,
        "device_code": device_code,
        "verifier": verifier,
        "token_endpoint": ep["token"],
        "expires_in": int(body.get("expires_in") or 300),
        "interval": int(body.get("interval") or 5),
        "message": f"请打开 MiniMax {ep['label']}授权页并核对确认码 {user_code}",
    }


def poll_minimax_device_login(session_data: dict, proxy: str = "") -> dict:
    kwargs = {
        "data": {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": session_data["device_code"],
            "client_id": "mcode-public",
            "code_verifier": session_data["verifier"],
        },
        "headers": {"Accept": "application/json"},
        "timeout": 20,
    }
    if proxy:
        kwargs["proxies"] = {"http": proxy, "https": proxy}
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.post(session_data["token_endpoint"], **kwargs)
            body = resp.json() if resp.content else {}
    except Exception as exc:
        return {"ok": True, "status": "pending", "message": f"等待授权确认（网络波动：{type(exc).__name__}）"}

    if resp.status_code >= 400:
        err = str(body.get("error") or "")
        if err in ("authorization_pending", "slow_down"):
            return {"ok": True, "status": "pending", "message": "等待在浏览器中点击确认授权..."}
        return {"ok": False, "status": "error", "message": f"MiniMax 授权失败：{err or resp.status_code}"}

    at = str(body.get("access_token") or "").strip()
    rt = str(body.get("refresh_token") or "").strip()
    if not at or not rt:
        return {"ok": True, "status": "pending", "message": "等待授权完成..."}
    exp_in = int(body.get("expires_in") or 3600)
    return {
        "ok": True,
        "status": "done",
        "site": session_data.get("site", "cn"),
        "access_token": at,
        "refresh_token": rt,
        "expires_at_ms": int((time.time() + exp_in) * 1000),
        "message": "MiniMax 编程版设备授权成功",
    }


def refresh_minimax_credential(refresh_token: str, site: str = "cn", proxy: str = "") -> dict:
    rt = str(refresh_token or "").strip()
    if not rt:
        return {"ok": False, "message": "缺少刷新令牌，请重新进行 MiniMax 设备授权"}
    ep = _minimax_endpoints(site)
    kwargs = {
        "data": {
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "client_id": "mcode-public",
            "scope": "agent.default",
            "audience": "agent-backend",
        },
        "headers": {"Accept": "application/json"},
        "timeout": 20,
    }
    if proxy:
        kwargs["proxies"] = {"http": proxy, "https": proxy}
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.post(ep["token"], **kwargs)
            body = resp.json() if resp.content else {}
    except Exception as exc:
        return {"ok": False, "message": f"MiniMax 续期请求失败：{exc}"}
    at = str(body.get("access_token") or "").strip()
    new_rt = str(body.get("refresh_token") or "").strip()
    if resp.status_code != 200 or not at or not new_rt:
        err = body.get("error_description") or body.get("error") or f"HTTP {resp.status_code}"
        return {"ok": False, "message": f"MiniMax 令牌续期失败：{err}"}
    exp_in = int(body.get("expires_in") or 3600)
    return {
        "ok": True,
        "access_token": at,
        "refresh_token": new_rt,
        "expires_at_ms": int((time.time() + exp_in) * 1000),
        "message": "MiniMax 令牌续期成功（已保存新轮换令牌）",
    }
