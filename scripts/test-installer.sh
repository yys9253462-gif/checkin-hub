#!/usr/bin/env bash
# WorkBuddy 自动签到面板 · 一键安装脚本全量自动化回归套件（含边界单测、脏 WAL 恢复、损坏 venv 自愈、--diagnose 脱敏与虚拟终端交互菜单，仅在测试机运行）
set -euo pipefail

SRC_DIR="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
INSTALLER="$SRC_DIR/install.sh"
STAMP="$$"
TEST_DIR="/opt/wb-panel-test-${STAMP}"
TEST_SVC="wb-panel-test-${STAMP}"
MENU_DIR="/opt/wb-panel-menu-${STAMP}"
MENU_SVC="wb-panel-menu-${STAMP}"
TEST_PASS="TestPass_2026!"
NEW_PASS="NewPass_2026_OK!"
PWN_MARKER="/tmp/wb_pwned_${STAMP}"
BAK_FILE="/tmp/wb_test_backup_${STAMP}.tar.gz"
EVIL_BAK="/tmp/wb_evil_backup_${STAMP}.tar.gz"
CORRUPT_BAK="/tmp/wb_corrupt_db_${STAMP}.tar.gz"
EVIL_ESCAPE="/tmp/wb_tar_escape_${STAMP}"
BAD_SYNTAX_SRC="/tmp/wb_bad_syntax_${STAMP}"
BAD_RUNTIME_SRC="/tmp/wb_bad_runtime_${STAMP}"
FAKE_CADDY="/tmp/wb_fake_caddy_${STAMP}"
FAKE_CADDY_NONL="/tmp/wb_fake_caddy_nonl_${STAMP}"
PRESERVE_TMP="/tmp/wb_preserve_test_${STAMP}"
LOCK_READY="/tmp/wb_lock_ready_${STAMP}"
LOCK_HOLD_PID=""

PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); printf '  [通过] %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  [失败] %s\n' "$*"; }

# shellcheck disable=SC2329
cleanup() {
  if [ -n "${LOCK_HOLD_PID:-}" ]; then
    kill "$LOCK_HOLD_PID" 2>/dev/null || true
    wait "$LOCK_HOLD_PID" 2>/dev/null || true
    LOCK_HOLD_PID=""
  fi
  local svc
  for svc in "$TEST_SVC" "$MENU_SVC"; do
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
    rm -f "/etc/systemd/system/${svc}.service"
  done
  systemctl daemon-reload 2>/dev/null || true
  rm -rf \
    "$TEST_DIR" "$MENU_DIR" "$PWN_MARKER" \
    "$BAK_FILE" "$EVIL_BAK" "$CORRUPT_BAK" "$EVIL_ESCAPE" \
    "$BAD_SYNTAX_SRC" "$BAD_RUNTIME_SRC" \
    "$PRESERVE_TMP" "$LOCK_READY" \
    "$FAKE_CADDY" "${FAKE_CADDY}.bak-"* \
    "$FAKE_CADDY_NONL" "${FAKE_CADDY_NONL}.bak-"* \
    "/tmp/wb_inst_${STAMP}.log" "/tmp/wb_upg_${STAMP}.log" \
    "/tmp/wb_upg_bad_${STAMP}.log" "/tmp/wb_upg_venv_${STAMP}.log" \
    "/tmp/wb_upg_lock_${STAMP}.log" "/tmp/wb_menu_${STAMP}.log"
}
trap cleanup EXIT

printf '=== 开始运行一键安装脚本全量回归套件（CLI + 边界单测 + 脏WAL恢复 + venv自愈 + 脱敏体检 + 交互菜单，测试标识：%s） ===\n' "$STAMP"

# 1. 语法与纯 LF 换行检查
if bash -n "$INSTALLER"; then pass "bash -n 语法检查"; else fail "bash -n 语法检查"; fi

cr_cnt="$(tr -dc '\r' < "$INSTALLER" | wc -c | tr -d '[:space:]')"
if [ "$cr_cnt" = "0" ]; then
  pass "install.sh 纯 LF 换行校验（CR=0）"
else
  fail "install.sh 含非法 CR 字节数：$cr_cnt"
fi

# 2. 帮助输出完整性
help_out="$(bash "$INSTALLER" --help 2>&1 || true)"
if printf '%s' "$help_out" | grep -qF -e "wbcheckin" \
   && printf '%s' "$help_out" | grep -qF -e "--backup" \
   && printf '%s' "$help_out" | grep -qF -e "--restore" \
   && printf '%s' "$help_out" | grep -qF -e "--diagnose"; then
  pass "--help 包含新手菜单、快捷命令、备份恢复与脱敏体检说明"
else
  fail "--help 缺少关键说明"
fi

# 3. 参数拼写纠错
out="$(bash "$INSTALLER" --unstall 2>&1 || true)"
if printf '%s' "$out" | grep -qF -e "--uninstall"; then
  pass "拼错参数 --unstall 给出 --uninstall 纠错建议"
else
  fail "拼错参数 --unstall 未给出预期提示：$out"
fi

out2="$(bash "$INSTALLER" uninstall 2>&1 || true)"
if printf '%s' "$out2" | grep -qF -e "--uninstall"; then
  pass "漏写横杠 uninstall 给出 --uninstall 纠错建议"
else
  fail "漏写横杠 uninstall 未给出预期提示：$out2"
fi

out3="$(bash "$INSTALLER" --restor 2>&1 || true)"
if printf '%s' "$out3" | grep -qF -e "--restore"; then
  pass "拼错参数 --restor 给出 --restore 纠错建议"
else
  fail "拼错参数 --restor 未给出预期提示：$out3"
fi

out4="$(bash "$INSTALLER" --diagnoz 2>&1 || true)"
if printf '%s' "$out4" | grep -qF -e "--diagnose"; then
  pass "拼错参数 --diagnoz 给出 --diagnose 纠错建议"
else
  fail "拼错参数 --diagnoz 未给出预期提示：$out4"
fi

# 4. 非法参数与路径穿越快速拦截
check_bad_arg() {
  local desc="$1"; shift
  if bash "$INSTALLER" --yes "$@" >/dev/null 2>&1; then
    fail "非法参数未被拦截：${desc}"
  else
    pass "非法参数已拦截：${desc}"
  fi
}

check_bad_arg "--port 99（小于 1024）" --port 99
check_bad_arg "--port 70000（大于 65535）" --port 70000
check_bad_arg "--caddy-mode bogus" --caddy-mode bogus
check_bad_arg "--dir relative/path" --dir relative/path
check_bad_arg "--dir /opt（系统关键目录）" --dir /opt
check_bad_arg "--dir /opt/（尾斜杠绕过）" --dir /opt/
check_bad_arg "--dir /opt/foo/../bar（路径穿越）" --dir /opt/foo/../bar
check_bad_arg "--dir 含空格路径" --dir "/opt/wb panel bad"
check_bad_arg "--domain bad_domain" --domain bad_domain
check_bad_arg "--bind 999.999.999.999（越界地址）" --bind 999.999.999.999
check_bad_arg "--password 过短" --password short

# 5. 内部核心逻辑隔离单测（POSIX awk 兼容 mawk + 共享 Caddy 冲突检测、无尾换行接入与幂等摘除）
#    完全在 /tmp 临时文件内运行，绝不碰宿主真实 /etc/caddy/Caddyfile
cat > "$FAKE_CADDY" <<'EOF'
# comment.example.com {
axexample.com {
    reverse_proxy 127.0.0.1:9001
}
foo.example.com, dup.example.com {
    reverse_proxy 127.0.0.1:9002
}
EOF
# 构造末尾缺少换行符的模拟 Caddyfile（最后字节为 '}' 而非 0x0a）
printf 'keep.example.com {\n    reverse_proxy 127.0.0.1:9009\n}' > "$FAKE_CADDY_NONL"

unit_res="$(
  bash -euo pipefail -c '
    # 载入安装脚本函数定义（跳过末尾 main 入口执行）
    eval "$(sed "\$d" "$1")"
    # 验证纯 POSIX awk 端口转发区间解析（同时覆盖区间与行尾单端口）
    ranges="$(printf "%s\n%s\n" \
      "-A PREROUTING -p udp --dport 20000:40000 -j REDIRECT --to-ports 443" \
      "-A PREROUTING -p tcp --dport 9090" | awk '\''
        {
          line = $0
          while (match(line, /--dport[[:space:]]+[0-9]+(:[0-9]+)?/)) {
            tok = substr(line, RSTART, RLENGTH)
            sub(/^--dport[[:space:]]+/, "", tok)
            if (index(tok, ":") > 0) { sub(/:/, "-", tok); print tok }
            else { print tok "-" tok }
            line = substr(line, RSTART + RLENGTH)
          }
        }
      '\'')"
    port_in_ranges 25000 "$ranges" || { echo "FAIL:range_25000"; exit 1; }
    port_in_ranges 9090 "$ranges"  || { echo "FAIL:single_9090"; exit 1; }
    if port_in_ranges 8765 "$ranges"; then echo "FAIL:false_8765"; exit 1; fi

    # 验证域名点号转义与注释过滤（不误报冲突）
    if check_caddy_domain_conflict "$2" "a.example.com" "testsvc"; then echo "FAIL:dot_false_pos"; exit 1; fi
    if check_caddy_domain_conflict "$2" "comment.example.com" "testsvc"; then echo "FAIL:comment_false_pos"; exit 1; fi
    # 验证多域名逗号行精确拦截冲突
    if ! check_caddy_domain_conflict "$2" "dup.example.com" "testsvc"; then echo "FAIL:comma_missed"; exit 1; fi

    # 验证标准文件写入托管块后摘除不残留多余空行
    before_md5="$(md5sum "$2" | awk "{print \$1}")"
    append_caddy_managed_block "$2" "new.example.com" "18765" "testsvc"
    strip_caddy_managed_block "$2" "testsvc"
    after_md5="$(md5sum "$2" | awk "{print \$1}")"
    [ "$before_md5" = "$after_md5" ] || { echo "FAIL:strip_not_clean"; exit 1; }

    # 验证无末尾换行符的 Caddyfile 接入托管块不粘连原末行，且摘除后原末行完好无损
    append_caddy_managed_block "$3" "panel.example.com" "18766" "testsvc"
    grep -qx "}" "$3" || { echo "FAIL:nonl_brace_glued"; exit 1; }
    grep -qF -e "# >>> testsvc managed block" "$3" || { echo "FAIL:nonl_block_missing"; exit 1; }
    strip_caddy_managed_block "$3" "testsvc"
    if grep -qF -e "testsvc managed block" "$3"; then echo "FAIL:nonl_strip_leftover"; exit 1; fi
    expected_nonl="$(printf "keep.example.com {\n    reverse_proxy 127.0.0.1:9009\n}\n")"
    actual_nonl="$(cat "$3")"
    [ "$actual_nonl" = "$expected_nonl" ] || { echo "FAIL:nonl_corrupted_orig"; exit 1; }
    echo "UNIT_OK"
  ' _ "$INSTALLER" "$FAKE_CADDY" "$FAKE_CADDY_NONL" 2>&1 || true
)"
if printf '%s' "$unit_res" | grep -qF -e "UNIT_OK"; then
  pass "POSIX awk 端口区间 + Caddy 冲突检测 + 无尾换行安全接入与摘除全通过"
else
  fail "内部单测异常：$unit_res"
fi

# 5b. preserve_newer_engines 真实 engine/platforms/* 回归单测（线上更新版保高 + 仓库新版正常升级 + 坏语法拦截）
preserve_res="$(
  bash -euo pipefail -c '
    eval "$(sed "\$d" "$1")"
    root="$2"
    rm -rf "$root"
    old_e="$root/old_engine"
    new_e="$root/new_engine"
    mkdir -p \
      "$old_e/platforms/raccoon" "$new_e/platforms/raccoon" \
      "$old_e/platforms/minimax" "$new_e/platforms/minimax" \
      "$old_e/platforms/qoder" "$new_e/platforms/qoder" \
      "$old_e/platforms/doubaowork" "$new_e/platforms/doubaowork" \
      "$old_e/platforms/trae" "$new_e/platforms/trae"

    # 根目录 WorkBuddy：线上更新版 v3.60 / v65 应保高，覆盖仓库旧版 v3.57 / v63
    printf "# WorkBuddy 全能签到脚本 v3.60\n# ONLINE_WB_CN\n" > "$old_e/workbuddy_daily.py"
    printf "# ONLINE_WB_INTL\n" > "$old_e/workbuddy_intl_daily.py"
    printf "{\"release_tag\":\"v65\",\"commit_sha\":\"aaaa1111aaaa1111\",\"synced_at\":\"2026-12-30 12:00:00\"}\n" > "$old_e/upstream_meta.json"
    printf "# WorkBuddy 全能签到脚本 v3.57\n# REPO_WB_CN\n" > "$new_e/workbuddy_daily.py"
    printf "# REPO_WB_INTL\n" > "$new_e/workbuddy_intl_daily.py"
    printf "{\"release_tag\":\"v63\",\"commit_sha\":\"bbbb2222bbbb2222\",\"synced_at\":\"2026-12-24 13:25:00\"}\n" > "$new_e/upstream_meta.json"

    # 场景 1a（线上版 tag 更高）：raccoon 线上 v1.3.0 > 仓库 v1.2.0 -> 应保留线上版
    printf "# ONLINE_RACCOON_V130\nprint(1)\n" > "$old_e/platforms/raccoon/raccoon_daily.py"
    printf "{\"release_tag\":\"v1.3.0\",\"commit_sha\":\"1111aaaa1111aaaa\",\"synced_at\":\"2026-12-30 10:00:00\"}\n" > "$old_e/platforms/raccoon/upstream_meta.json"
    printf "# REPO_RACCOON_V120\nprint(0)\n" > "$new_e/platforms/raccoon/raccoon_daily.py"
    printf "{\"release_tag\":\"v1.2.0\",\"commit_sha\":\"2222bbbb2222bbbb\",\"synced_at\":\"2026-12-24 13:25:00\"}\n" > "$new_e/platforms/raccoon/upstream_meta.json"

    # 场景 1b（同 tag 不同 commit，线上 updated_at 更晚）：minimax 应保留线上热修版
    printf "# ONLINE_MINIMAX_HOTFIX\nprint(1)\n" > "$old_e/platforms/minimax/minimax_daily.py"
    printf "{\"release_tag\":\"v1.1.0\",\"commit_sha\":\"3333cccc3333cccc\",\"updated_at\":\"2026-12-31 09:00:00\"}\n" > "$old_e/platforms/minimax/upstream_meta.json"
    printf "# REPO_MINIMAX_BASE\nprint(0)\n" > "$new_e/platforms/minimax/minimax_daily.py"
    printf "{\"release_tag\":\"v1.1.0\",\"commit_sha\":\"4444dddd4444dddd\",\"synced_at\":\"2026-12-24 13:25:00\"}\n" > "$new_e/platforms/minimax/upstream_meta.json"

    # 场景 2a（仓库大版本 tag 更高）：qoder 线上 v1.0.24 < 仓库 v1.1.0 -> 必须采用仓库新版
    printf "# OLD_QODER\nprint(0)\n" > "$old_e/platforms/qoder/qoder_daily.py"
    printf "{\"release_tag\":\"v1.0.24\",\"commit_sha\":\"5555eeee5555eeee\",\"synced_at\":\"2026-12-31 12:00:00\"}\n" > "$old_e/platforms/qoder/upstream_meta.json"
    printf "# REPO_NEW_QODER\nprint(1)\n" > "$new_e/platforms/qoder/qoder_daily.py"
    printf "{\"release_tag\":\"v1.1.0\",\"commit_sha\":\"6666ffff6666ffff\",\"synced_at\":\"2026-12-28 10:00:00\"}\n" > "$new_e/platforms/qoder/upstream_meta.json"

    # 场景 2b（同 tag 仓库时间更新）：doubaowork 仓库 12-30 > 线上 12-20 -> 必须采用仓库新版
    printf "# OLD_DOUBAO\nprint(0)\n" > "$old_e/platforms/doubaowork/doubaowork_daily.py"
    printf "{\"release_tag\":\"v1.4.0\",\"commit_sha\":\"7777aaaa7777aaaa\",\"synced_at\":\"2026-12-20 10:00:00\"}\n" > "$old_e/platforms/doubaowork/upstream_meta.json"
    printf "# REPO_NEW_DOUBAO\nprint(1)\n" > "$new_e/platforms/doubaowork/doubaowork_daily.py"
    printf "{\"release_tag\":\"v1.4.0\",\"commit_sha\":\"8888bbbb8888bbbb\",\"commit_date\":\"2026-12-30T10:00:00Z\"}\n" > "$new_e/platforms/doubaowork/upstream_meta.json"

    # 场景 3（旧版语法损坏）：trae 线上标称 v9.9.9 但脚本语法损坏 -> 必须被 ast.parse 拒绝并采用新版
    printf "def broken_syntax(:\n" > "$old_e/platforms/trae/trae_checkin.py"
    printf "{\"release_tag\":\"v9.9.9\",\"commit_sha\":\"9999cccc9999cccc\",\"synced_at\":\"2026-12-31 12:00:00\"}\n" > "$old_e/platforms/trae/upstream_meta.json"
    printf "# REPO_SAFE_TRAE\nprint(1)\n" > "$new_e/platforms/trae/trae_checkin.py"
    printf "{\"release_tag\":\"v1.2.4\",\"commit_sha\":\"0000dddd0000dddd\",\"synced_at\":\"2026-12-24 13:25:00\"}\n" > "$new_e/platforms/trae/upstream_meta.json"

    preserve_newer_engines "$old_e" "$new_e"

    grep -qF "# ONLINE_WB_CN" "$new_e/workbuddy_daily.py" || { echo "FAIL:wb_not_kept"; exit 1; }
    grep -qF "# ONLINE_RACCOON_V130" "$new_e/platforms/raccoon/raccoon_daily.py" || { echo "FAIL:raccoon_not_kept"; exit 1; }
    grep -qF "\"v1.3.0\"" "$new_e/platforms/raccoon/upstream_meta.json" || { echo "FAIL:raccoon_meta_not_kept"; exit 1; }
    grep -qF "# ONLINE_MINIMAX_HOTFIX" "$new_e/platforms/minimax/minimax_daily.py" || { echo "FAIL:minimax_not_kept"; exit 1; }
    grep -qF "# REPO_NEW_QODER" "$new_e/platforms/qoder/qoder_daily.py" || { echo "FAIL:qoder_blocked_upgrade"; exit 1; }
    grep -qF "# REPO_NEW_DOUBAO" "$new_e/platforms/doubaowork/doubaowork_daily.py" || { echo "FAIL:doubao_blocked_upgrade"; exit 1; }
    grep -qF "# REPO_SAFE_TRAE" "$new_e/platforms/trae/trae_checkin.py" || { echo "FAIL:trae_bad_syntax_kept"; exit 1; }
    echo "PRESERVE_OK"
  ' _ "$INSTALLER" "$PRESERVE_TMP" 2>&1 || true
)"
if printf '%s' "$preserve_res" | grep -qF -e "PRESERVE_OK"; then
  pass "preserve_newer_engines 覆盖 engine/platforms/* 保高、大版本正常升级与坏语法拦截全通过"
else
  fail "preserve_newer_engines 回归失败：$preserve_res"
fi

# 6. dry-run 无副作用
if bash "$INSTALLER" --dry-run --yes --dir "$TEST_DIR" --service-name "$TEST_SVC" --source-dir "$SRC_DIR" --port auto --no-domain >/dev/null 2>&1 \
   && [ ! -d "$TEST_DIR" ] && [ ! -f "/etc/systemd/system/${TEST_SVC}.service" ]; then
  pass "--dry-run 预演零副作用"
else
  fail "--dry-run 产生了意外文件或失败"
fi

# 7. 非交互模式真实隔离安装
if bash "$INSTALLER" --yes --dir "$TEST_DIR" --service-name "$TEST_SVC" --source-dir "$SRC_DIR" \
     --port auto --bind 127.0.0.1 --no-domain --password "$TEST_PASS" >"/tmp/wb_inst_${STAMP}.log" 2>&1; then
  pass "非交互隔离安装执行成功"
else
  fail "非交互隔离安装失败（尾行：$(tail -n 12 "/tmp/wb_inst_${STAMP}.log" | tr '\n' ' ')）"
fi

PORT="$(awk -F= '/^SAVED_PORT=/{print $2}' "$TEST_DIR/install.conf" 2>/dev/null || true)"
if [[ "$PORT" =~ ^[0-9]+$ ]]; then
  pass "状态文件正确记录自动分配端口：$PORT"
else
  fail "无法从状态文件读取端口：$PORT"
fi

# 8. 权限与 systemd 单元安全基线检查
conf_perm="$(stat -c '%a' "$TEST_DIR/install.conf" 2>/dev/null || echo '')"
data_perm="$(stat -c '%a' "$TEST_DIR/data" 2>/dev/null || echo '')"
if [ "$conf_perm" = "600" ] && [ "$data_perm" = "700" ] \
   && grep -qF "UMask=0077" "/etc/systemd/system/${TEST_SVC}.service"; then
  pass "敏感目录、状态文件权限与 systemd UMask=0077 收敛符合预期（data=700, install.conf=600）"
else
  fail "权限或 systemd 单元不符合预期（data=$data_perm, install.conf=$conf_perm）"
fi

# 9. 真实健康接口与登录鉴权检查
health="$(curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)"
if printf '%s' "$health" | grep -q '"ok": *true'; then
  pass "健康探针 /api/health 返回正常"
else
  fail "健康探针返回异常：$health"
fi

login_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/api/auth/login" \
  -H "Content-Type: application/json" -d "{\"password\":\"${TEST_PASS}\"}")"
if [ "$login_code" = "200" ]; then
  pass "初始密码真实 HTTP 登录返回 200"
else
  fail "初始密码真实 HTTP 登录失败（HTTP $login_code）"
fi

# 10. 自存脚本自我定位（不传 --dir）
status_out="$(bash "$TEST_DIR/install.sh" --status 2>&1 || true)"
if printf '%s' "$status_out" | grep -qF -e "$TEST_SVC" \
   && printf '%s' "$status_out" | grep -qF -e "正常响应" \
   && printf '%s' "$status_out" | grep -qF -e "脚本版本"; then
  pass "自存脚本不带 --dir 自动定位并完成 --status 检测"
else
  fail "自存脚本 --status 异常：$status_out"
fi

# 11. 配置文件代码注入免疫验证
# shellcheck disable=SC2016
printf '\nEVIL=$(touch %s)\n' "$PWN_MARKER" >> "$TEST_DIR/install.conf"
bash "$TEST_DIR/install.sh" --status >/dev/null 2>&1 || true
if [ ! -f "$PWN_MARKER" ]; then
  pass "install.conf 白名单解析免疫命令注入"
else
  fail "发生配置文件命令注入！"
fi

# 12. 一致性热备份（--backup 防自递归）+ 脏 WAL/SHM 清理与完整性恢复 + 损坏库拦截 + 恶意穿越拦截
if bash "$TEST_DIR/install.sh" --backup "$TEST_DIR/data/self.tar.gz" >/dev/null 2>&1 \
   || bash "$TEST_DIR/install.sh" --backup "$TEST_DIR/inside.tar.gz" >/dev/null 2>&1; then
  fail "--backup 未拦截落入安装目录或 data 目录内部的递归危险路径！"
else
  pass "--backup 成功拦截落入安装目录/data 目录内部的备份路径"
fi

printf 'before-backup-v1\n' > "$TEST_DIR/data/restore_marker.txt"
chmod 600 "$TEST_DIR/data/restore_marker.txt"
if bash "$TEST_DIR/install.sh" --backup "$BAK_FILE" >/dev/null 2>&1 \
   && [ -f "$BAK_FILE" ] \
   && [ "$(stat -c '%a' "$BAK_FILE" 2>/dev/null || echo '')" = "600" ]; then
  pass "--backup 热备份生成成功且权限严格收敛为 600"
else
  fail "--backup 热备份失败或权限不符合 600"
fi

# 12b. 故意向当前 data/ 注入脏 panel.db-wal 与 panel.db-shm 后执行恢复，验证清理彻底且 PRAGMA integrity_check=ok
printf 'mutated-after-backup\n' > "$TEST_DIR/data/restore_marker.txt"
python3 - "$TEST_DIR/data/panel.db-wal" "$TEST_DIR/data/panel.db-shm" <<'PYEOF'
import sys
for p in sys.argv[1:]:
    with open(p, "wb") as fp:
        fp.write(b"CORRUPT_DIRTY_WAL_GARBAGE_BYTES_" * 64)
PYEOF
if bash "$TEST_DIR/install.sh" --restore "$BAK_FILE" --yes >/dev/null 2>&1 \
   && [ "$(cat "$TEST_DIR/data/restore_marker.txt" 2>/dev/null || true)" = "before-backup-v1" ]; then
  db_ok="$(python3 - "$TEST_DIR/data/panel.db" <<'PYEOF'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1], timeout=10)
try:
    row = conn.execute("PRAGMA integrity_check").fetchone()
    print(row[0] if row else "bad")
finally:
    conn.close()
PYEOF
  )"
  h_after_res="$(curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)"
  if [ "$db_ok" = "ok" ] && printf '%s' "$h_after_res" | grep -q '"ok": *true'; then
    pass "--restore --yes 清除脏 WAL/SHM、完整还原数据并通过 SQLite integrity_check=ok 与健康探针"
  else
    fail "--restore 后数据库校验或健康接口异常（db=$db_ok health=$h_after_res）"
  fi
else
  fail "--restore --yes 在脏 WAL 场景下恢复失败"
fi

# 12c. 构造内含损坏 SQLite 数据库的备份包，必须被完整性门禁拒绝且现网服务零损伤
python3 - "$CORRUPT_BAK" <<'PYEOF'
import io
import sys
import tarfile

with tarfile.open(sys.argv[1], "w:gz") as tf:
    for name, raw in (("data/config.json", b"{}"), ("data/panel.db", b"NOT_A_VALID_SQLITE_FILE_" * 16)):
        info = tarfile.TarInfo(name=name)
        info.size = len(raw)
        tf.addfile(info, io.BytesIO(raw))
PYEOF
corrupt_out=""
if corrupt_out="$(bash "$TEST_DIR/install.sh" --restore "$CORRUPT_BAK" --yes 2>&1)"; then
  fail "损坏 SQLite 数据库备份包竟通过了 --restore！"
elif printf '%s' "$corrupt_out" | grep -qF -e "完整性" \
     && [ "$(cat "$TEST_DIR/data/restore_marker.txt" 2>/dev/null || true)" = "before-backup-v1" ]; then
  pass "--restore 成功拦截损坏的 panel.db 备份包并保护现有数据完好"
else
  fail "损坏数据库备份包拦截输出异常（输出：$corrupt_out）"
fi

# 12d. 构造同时含合法 data/config.json 与路径穿越成员（../escape 及 ../../data/pwn.txt）的恶意备份包，必须触发目录穿越拦截
python3 - "$EVIL_BAK" "$(basename "$EVIL_ESCAPE")" <<'PYEOF'
import io
import sys
import tarfile

out_tar, esc_name = sys.argv[1], sys.argv[2]
with tarfile.open(out_tar, "w:gz") as tf:
    entries = [
        ("data/config.json", b"{}"),
        (f"../{esc_name}", b"pwn"),
        ("../../data/pwn.txt", b"pwn2"),
    ]
    for name, raw in entries:
        info = tarfile.TarInfo(name=name)
        info.size = len(raw)
        tf.addfile(info, io.BytesIO(raw))
PYEOF
evil_out=""
if evil_out="$(bash "$TEST_DIR/install.sh" --restore "$EVIL_BAK" --yes 2>&1)"; then
  fail "恶意路径穿越备份包未被拦截！"
elif printf '%s' "$evil_out" | grep -qF -e "目录穿越" \
     && [ ! -f "$EVIL_ESCAPE" ] \
     && [ ! -f "$TEST_DIR/data/pwn.txt" ]; then
  pass "--restore 精确命中「目录穿越」拦截恶意备份包且零写入"
else
  fail "恶意备份包未命中目录穿越拦截或发生意外写入（输出：$evil_out）"
fi

# 13. 原地升级（正常升级 + 语法错误拦截 + 运行期健康失败自动回滚 + 损坏 venv 自动重建自愈）
if bash "$TEST_DIR/install.sh" --upgrade --yes --source-dir "$SRC_DIR" >"/tmp/wb_upg_${STAMP}.log" 2>&1; then
  pass "--upgrade 带健康门禁原地升级通过"
else
  fail "--upgrade 失败（尾行：$(tail -n 10 "/tmp/wb_upg_${STAMP}.log" | tr '\n' ' ')）"
fi

# 13a. 坏源码语法门禁（改坏 panel/auth.py）
mkdir -p "$BAD_SYNTAX_SRC"
cp -a "$SRC_DIR/panel" "$SRC_DIR/engine" "$SRC_DIR/requirements.txt" "$BAD_SYNTAX_SRC/"
printf '\ndef broken_syntax(:\n' >> "$BAD_SYNTAX_SRC/panel/auth.py"
if bash "$TEST_DIR/install.sh" --upgrade --yes --source-dir "$BAD_SYNTAX_SRC" >"/tmp/wb_upg_bad_${STAMP}.log" 2>&1; then
  fail "存在语法错误的 panel/auth.py 未被全量语法门禁拦截！"
else
  h_after_syn="$(curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)"
  if printf '%s' "$h_after_syn" | grep -q '"ok": *true'; then
    pass "--upgrade 全量语法门禁成功拦截损坏代码且旧版服务完好"
  else
    fail "语法门禁拦截后旧服务异常：$h_after_syn"
  fi
fi

# 13b. 运行期崩溃自动回滚测试（语法合法但启动立刻退出，触发健康门禁自动回滚 app.prev）
mkdir -p "$BAD_RUNTIME_SRC"
cp -a "$SRC_DIR/panel" "$SRC_DIR/engine" "$SRC_DIR/requirements.txt" "$BAD_RUNTIME_SRC/"
cat > "$BAD_RUNTIME_SRC/panel/server.py" <<'EOF'
import sys
if __name__ == "__main__":
    sys.exit(42)
EOF
if bash "$TEST_DIR/install.sh" --upgrade --yes --source-dir "$BAD_RUNTIME_SRC" >"/tmp/wb_upg_bad_${STAMP}.log" 2>&1; then
  fail "启动崩溃的新版代码竟通过了 --upgrade！"
else
  h_after_rb="$(curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)"
  if grep -qF -e "已自动回滚至上一版本" "/tmp/wb_upg_bad_${STAMP}.log" \
     && printf '%s' "$h_after_rb" | grep -q '"ok": *true'; then
    pass "--upgrade 新版启动崩溃时自动回滚 app.prev 并恢复健康运行"
  else
    fail "--upgrade 自动回滚异常（日志尾行：$(tail -n 10 "/tmp/wb_upg_bad_${STAMP}.log" | tr '\n' ' ')）"
  fi
fi

# 13c. 故意破坏 .venv/bin/python 为失效死软链后执行 --upgrade，验证自动重建独立虚拟环境并恢复服务健康
ln -sf "/nonexistent/broken-python-${STAMP}" "$TEST_DIR/.venv/bin/python"
if bash "$TEST_DIR/install.sh" --upgrade --yes --source-dir "$SRC_DIR" >"/tmp/wb_upg_venv_${STAMP}.log" 2>&1 \
   && grep -qF -e "自动重建" "/tmp/wb_upg_venv_${STAMP}.log" \
   && "$TEST_DIR/.venv/bin/python" -c "import requests" >/dev/null 2>&1; then
  h_after_venv="$(curl -fsS --max-time 5 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)"
  if printf '%s' "$h_after_venv" | grep -q '"ok": *true'; then
    pass "损坏 .venv/bin/python 软链后 --upgrade 自动重建虚拟环境并恢复服务健康"
  else
    fail "损坏 venv 重建后健康探针未通过：$h_after_venv"
  fi
else
  fail "损坏 .venv/bin/python 后自动重建失败（尾行：$(tail -n 12 "/tmp/wb_upg_venv_${STAMP}.log" | tr '\n' ' ')）"
fi

# 13d. 并发 --upgrade 撞 flock 不覆写活跃 panel_upgrade_status.json + write_upgrade_status 跨 upgrade_id 防污染验证
if command -v flock >/dev/null 2>&1; then
  active_status_f="$TEST_DIR/data/panel_upgrade_status.json"
  active_upg_id="upg-active-${STAMP}"
  cat > "$active_status_f" <<EOF
{
  "upgrade_id": "${active_upg_id}",
  "state": "downloading",
  "stage": "拉取源码与语法门禁",
  "message": "正在执行主升级任务",
  "started_at": "2026-12-31 12:00:00",
  "updated_at": "2026-12-31 12:00:05"
}
EOF
  chmod 600 "$active_status_f"
  rm -f "$LOCK_READY"
  (
    exec 9>"$TEST_DIR/data/.upgrade.lock"
    flock -x 9
    printf 'locked\n' > "$LOCK_READY"
    sleep 30
  ) &
  LOCK_HOLD_PID=$!
  for _w in 1 2 3 4 5 6 7 8 9 10; do
    [ -f "$LOCK_READY" ] && break
    sleep 0.2
  done
  lock_rc=0
  WB_UPGRADE_STATUS_FILE="$active_status_f" WB_UPGRADE_ID="upg-concurrent-${STAMP}" \
    bash "$TEST_DIR/install.sh" --upgrade --yes --dir "$TEST_DIR" --source-dir "$SRC_DIR" \
    >"/tmp/wb_upg_lock_${STAMP}.log" 2>&1 || lock_rc=$?
  kill "$LOCK_HOLD_PID" 2>/dev/null || true
  wait "$LOCK_HOLD_PID" 2>/dev/null || true
  LOCK_HOLD_PID=""
  rm -f "$LOCK_READY"
  lock_chk="$(python3 - "$active_status_f" "$active_upg_id" <<'PYEOF'
import json, sys
d = json.loads(open(sys.argv[1], encoding="utf-8").read())
assert d.get("state") == "downloading", d
assert d.get("upgrade_id") == sys.argv[2], d
assert d.get("stage") == "拉取源码与语法门禁", d
print("LOCK_STATUS_INTACT")
PYEOF
  2>&1 || true)"
  # 同步单测 write_upgrade_status 对异 ID 拒绝覆写、同 ID 允许推进
  status_guard_res="$(
    bash -euo pipefail -c '
      eval "$(sed "\$d" "$1")"
      export WB_UPGRADE_STATUS_FILE="$2"
      WB_UPGRADE_ID="upg-foreign-999" write_upgrade_status "failed" "locked" "不应写入"
      python3 -c "import json,sys; d=json.load(open(sys.argv[1],encoding=\"utf-8\")); assert d[\"state\"]==\"downloading\" and d[\"upgrade_id\"]==sys.argv[2]" "$2" "$3"
      WB_UPGRADE_ID="$3" write_upgrade_status "verifying" "健康探针核验" "同会话合法推进"
      python3 -c "import json,sys; d=json.load(open(sys.argv[1],encoding=\"utf-8\")); assert d[\"state\"]==\"verifying\" and d[\"upgrade_id\"]==sys.argv[2]" "$2" "$3"
      echo "GUARD_OK"
    ' _ "$INSTALLER" "$active_status_f" "$active_upg_id" 2>&1 || true
  )"
  rm -f "$active_status_f"
  if [ "$lock_rc" -ne 0 ] \
     && grep -qF -e "正在进行中" "/tmp/wb_upg_lock_${STAMP}.log" \
     && printf '%s' "$lock_chk" | grep -qF -e "LOCK_STATUS_INTACT" \
     && printf '%s' "$status_guard_res" | grep -qF -e "GUARD_OK"; then
    pass "并发 --upgrade 撞 flock 不覆写活跃状态文件且 write_upgrade_status 跨会话防护通过"
  else
    fail "并发升级锁或状态防护异常（rc=$lock_rc, chk=$lock_chk, guard=$status_guard_res）"
  fi
else
  printf '  [跳过] 未检测到 flock 工具，跳过并发升级锁测试\n'
fi

# 14. 重置密码后旧密码失效、新密码可用
if bash "$TEST_DIR/install.sh" --reset-password "$NEW_PASS" >/dev/null 2>&1; then
  old_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/api/auth/login" \
    -H "Content-Type: application/json" -d "{\"password\":\"${TEST_PASS}\"}")"
  new_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/api/auth/login" \
    -H "Content-Type: application/json" -d "{\"password\":\"${NEW_PASS}\"}")"
  if [ "$old_code" = "401" ] && [ "$new_code" = "200" ]; then
    pass "--reset-password 生效（旧密码 401，新密码 200）"
  else
    fail "--reset-password 验证异常（旧=$old_code 新=$new_code）"
  fi
else
  fail "--reset-password 执行失败"
fi

# 14b. --diagnose 脱敏排障体检报告验证（退出码 0、含关键诊断节且零密码/令牌/密钥泄漏）
diag_rc=0
diag_out="$(bash "$TEST_DIR/install.sh" --diagnose 2>&1)" || diag_rc=$?
if [ "$diag_rc" = "0" ] \
   && printf '%s' "$diag_out" | grep -qF -e "[1] 基础环境" \
   && printf '%s' "$diag_out" | grep -qF -e "[2] 安装与服务状态" \
   && printf '%s' "$diag_out" | grep -qF -e "[3] 网络监听、反向代理与防火墙" \
   && printf '%s' "$diag_out" | grep -qF -e "[4] 最近 20 条脱敏错误与关键服务日志" \
   && printf '%s' "$diag_out" | grep -qF -e "本地健康探针：正常响应" \
   && printf '%s' "$diag_out" | grep -qF -e "integrity_check=ok" \
   && ! printf '%s' "$diag_out" | grep -qF -e "$TEST_PASS" \
   && ! printf '%s' "$diag_out" | grep -qF -e "$NEW_PASS" \
   && ! printf '%s' "$diag_out" | grep -qE 'eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}'; then
  pass "--diagnose 脱敏体检报告退出码 0、信息完整且零密码/令牌泄露"
else
  fail "--diagnose 体检报告异常（rc=$diag_rc，摘录：$(printf '%s' "$diag_out" | head -n 15 | tr '\n' ' ')）"
fi

# 14c. 针对真实顶层字典结构 accounts_vault.json（{ "<账号标识>": { ... } }）验证 --diagnose 动态脱敏擦除生效
if python3 - "$INSTALLER" <<'PYEOF'
import json
import os
import subprocess
import sys
import tempfile

sh_text = open(sys.argv[1], "r", encoding="utf-8").read()
marker = "IFS= read -r -d '' py_sanitize <<'PYEOF' || true\n"
assert marker in sh_text, "missing sanitize snippet"
py_code = sh_text.split(marker, 1)[1].split("\nPYEOF\n", 1)[0]

with tempfile.TemporaryDirectory() as td:
    cfg_p = os.path.join(td, "config.json")
    vault_p = os.path.join(td, "accounts_vault.json")
    with open(cfg_p, "w", encoding="utf-8") as fp:
        json.dump({"notify": {"policy": "fail", "pushplus_token": "FAKE_NOTIFY_KEY_998877"}}, fp)
    # 真实 panel/storage.py 落盘格式：顶层字典键为账号标识，值为账号明细字典
    with open(vault_p, "w", encoding="utf-8") as fp:
        json.dump({
            "FAKE_ACC_KEY_776655": {
                "phone": "13900008899",
                "access_token": "CUSTOM_AT_SECRET_ALPHA99",
                "refresh_token": "CUSTOM_RT_SECRET_BETA88",
            }
        }, fp)
    sample = (
        "2026-12-04 12:00:00 ERROR 账号 FAKE_ACC_KEY_776655 凭证 "
        "CUSTOM_AT_SECRET_ALPHA99 / CUSTOM_RT_SECRET_BETA88 通知 FAKE_NOTIFY_KEY_998877 "
        "联系 test_demo@example.com 来源 203.0.113.45 监听 127.0.0.1:8765\n"
    )
    res = subprocess.run(["python3", "-c", py_code, cfg_p, vault_p], input=sample.encode("utf-8"), capture_output=True)
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")
    out = res.stdout.decode("utf-8")
    for secret in (
        "FAKE_ACC_KEY_776655",
        "CUSTOM_AT_SECRET_ALPHA99",
        "CUSTOM_RT_SECRET_BETA88",
        "FAKE_NOTIFY_KEY_998877",
        "test_demo@example.com",
        "203.0.113.45",
    ):
        assert secret not in out, f"leaked {secret}: {out}"
    assert "127.0.0.1:8765" in out

    # 额外验证传入整个 data 目录时，国际版与扩展平台（raccoon/qoder_cn/options.json）动态脱敏同样全覆盖
    intl_p = os.path.join(td, "intl_accounts_vault.json")
    with open(intl_p, "w", encoding="utf-8") as fp:
        json.dump({"INTL_KEY_880011": {"email": "intl_user@example.com", "access_token": "INTL_AT_SECRET_Z77"}}, fp)
    os.makedirs(os.path.join(td, "platforms", "raccoon"), exist_ok=True)
    with open(os.path.join(td, "platforms", "raccoon", "vault.json"), "w", encoding="utf-8") as fp:
        json.dump({"rc_112233": {"credentials": {"access_token": "RACCOON_AT_SECRET_X66", "refresh_token": "RACCOON_RT_SECRET_Y55"}}}, fp)
    with open(os.path.join(td, "platforms", "raccoon", "options.json"), "w", encoding="utf-8") as fp:
        json.dump({"proxy": "socks5h://proxy_user:PROXY_PASS_W44@198.51.100.8:1080"}, fp)
    sample2 = (
        "2026-12-31 12:00:00 ERROR 国际 INTL_AT_SECRET_Z77 小浣熊 RACCOON_AT_SECRET_X66 "
        "RACCOON_RT_SECRET_Y55 代理 socks5h://proxy_user:PROXY_PASS_W44@198.51.100.8:1080\n"
    )
    res2 = subprocess.run(["python3", "-c", py_code, cfg_p, td], input=sample2.encode("utf-8"), capture_output=True)
    assert res2.returncode == 0, res2.stderr.decode("utf-8", "replace")
    out2 = res2.stdout.decode("utf-8")
    for secret in ("INTL_AT_SECRET_Z77", "RACCOON_AT_SECRET_X66", "RACCOON_RT_SECRET_Y55", "PROXY_PASS_W44"):
        assert secret not in out2, f"leaked multi-platform secret {secret}: {out2}"
PYEOF
then
  pass "--diagnose 双区与扩展平台动态脱敏验证通过"
else
  fail "--diagnose 双区与扩展平台动态脱敏验证失败"
fi

# 14d. --diagnose 全平台账号汇总（国内版 + 国际版 + 扩展平台 raccoon / qoder_cn）且零凭据泄露验证
mkdir -p "$TEST_DIR/data/platforms/raccoon" "$TEST_DIR/data/platforms/qoder_cn"
cat > "$TEST_DIR/data/accounts_vault.json" <<'EOF'
{
  "13800138001": {"phone": "13800138001", "access_token": "FAKE_CN_AT_9011"},
  "13800138002": {"phone": "13800138002", "access_token": "FAKE_CN_AT_9012"}
}
EOF
cat > "$TEST_DIR/data/intl_accounts_vault.json" <<'EOF'
{
  "intl_demo_01": {"email": "intl_diag@example.com", "access_token": "FAKE_INTL_AT_9022"}
}
EOF
cat > "$TEST_DIR/data/platforms/raccoon/vault.json" <<'EOF'
{
  "rc_01": {"credentials": {"access_token": "FAKE_RACCOON_AT_9033"}},
  "rc_02": {"credentials": {"access_token": "FAKE_RACCOON_AT_9034"}}
}
EOF
cat > "$TEST_DIR/data/platforms/qoder_cn/vault.json" <<'EOF'
{
  "qdc_01": {"credentials": {"access_token": "FAKE_QODER_AT_9044"}}
}
EOF
chmod 600 \
  "$TEST_DIR/data/accounts_vault.json" \
  "$TEST_DIR/data/intl_accounts_vault.json" \
  "$TEST_DIR/data/platforms/raccoon/vault.json" \
  "$TEST_DIR/data/platforms/qoder_cn/vault.json"
diag_multi_rc=0
diag_multi_out="$(bash "$TEST_DIR/install.sh" --diagnose 2>&1)" || diag_multi_rc=$?
if [ "$diag_multi_rc" = "0" ] \
   && printf '%s' "$diag_multi_out" | grep -qF -e "总计 6 个" \
   && printf '%s' "$diag_multi_out" | grep -qF -e "WorkBuddy 国内版 2" \
   && printf '%s' "$diag_multi_out" | grep -qF -e "WorkBuddy 国际版 1" \
   && printf '%s' "$diag_multi_out" | grep -qF -e "商汤小浣熊 2" \
   && printf '%s' "$diag_multi_out" | grep -qF -e "Qoder 国内版 1" \
   && ! printf '%s' "$diag_multi_out" | grep -qE '13800138001|13800138002|intl_diag@example\.com|FAKE_CN_AT_|FAKE_INTL_AT_|FAKE_RACCOON_AT_|FAKE_QODER_AT_'; then
  pass "--diagnose 准确汇总国内版 + 国际版 + 扩展平台共 6 个账号且零凭据/手机号泄露"
else
  fail "--diagnose 多平台账号汇总或脱敏异常（rc=$diag_multi_rc，输出：$(printf '%s' "$diag_multi_out" | grep -E '已登记账号数|错误' | tr '\n' ' ')）"
fi

# 15. 默认卸载保留数据 + 重装恢复 + 彻底清空卸载
printf 'keep-marker\n' > "$TEST_DIR/data/keep_check.txt"
if bash "$TEST_DIR/install.sh" --uninstall --yes >/dev/null 2>&1 \
   && [ ! -f "/etc/systemd/system/${TEST_SVC}.service" ] \
   && [ -f "$TEST_DIR/data/keep_check.txt" ]; then
  pass "默认卸载已清理服务并完整保留 data/ 数据目录"
else
  fail "默认卸载未按预期保留 data/ 或残留服务文件"
fi

if bash "$INSTALLER" --yes --dir "$TEST_DIR" --service-name "$TEST_SVC" --source-dir "$SRC_DIR" \
     --port auto --bind 127.0.0.1 --no-domain >/dev/null 2>&1 \
   && [ -f "$TEST_DIR/data/keep_check.txt" ] \
   && bash "$TEST_DIR/install.sh" --uninstall --yes --purge >/dev/null 2>&1 \
   && [ ! -d "$TEST_DIR" ] \
   && [ ! -f "/etc/systemd/system/${TEST_SVC}.service" ]; then
  pass "重装数据恢复 + --purge 彻底卸载零残留"
else
  fail "重装恢复或 --purge 彻底卸载失败"
fi

# 16. 真实虚拟终端（PTY）新手交互式主菜单端到端验证：
#     选 4(环境自检) → 回车 → 选 1(一键极速安装) → 回车 → 选 1(查看状态) → 回车
#     → 选 6(重置密码故意输入过短密码 123 触发报错，验证绝不退出菜单！) → 回车
#     → 选 3(重启服务) → 回车 → 选 8(备份数据) → 回车 → 选 10(脱敏排障体检报告) → 回车
#     → 选 11(卸载：中文回答「是」+「是」彻底清空) → 回车 → 选 0(退出)
if command -v script >/dev/null 2>&1; then
  before_bak="$(find /root -maxdepth 1 -type f -name 'wb-checkin-backup-*.tar.gz' 2>/dev/null | sort || true)"
  menu_cmd="bash '$INSTALLER' --menu --dir '$MENU_DIR' --service-name '$MENU_SVC' --source-dir '$SRC_DIR'"
  if printf '4\n\n1\n\n1\n\n6\n123\n\n3\n\n8\n\n10\n\n11\n是\n是\n\n0\n' | timeout 180 script -qec "$menu_cmd" /dev/null >"/tmp/wb_menu_${STAMP}.log" 2>&1; then
    menu_out="$(cat "/tmp/wb_menu_${STAMP}.log")"
    if printf '%s' "$menu_out" | grep -qF -e "服务器环境自检结果" \
       && printf '%s' "$menu_out" | grep -qF -e "安装完成" \
       && printf '%s' "$menu_out" | grep -qF -e "本地健康探针：正常响应" \
       && printf '%s' "$menu_out" | grep -qF -e "已安全留在管理菜单中" \
       && printf '%s' "$menu_out" | grep -qF -e "热备份" \
       && printf '%s' "$menu_out" | grep -qF -e "脱敏排障体检报告" \
       && [ ! -d "$MENU_DIR" ] \
       && [ ! -f "/etc/systemd/system/${MENU_SVC}.service" ]; then
      pass "PTY 交互式新手大菜单全链路通过（自检→极速安装→状态→短密码容错留菜单→重启→热备份→脱敏体检→中文确认彻底卸载）"
    else
      fail "PTY 交互式大菜单关键输出缺失或卸载残留（尾行：$(tail -n 20 "/tmp/wb_menu_${STAMP}.log" | tr '\n' ' ')）"
    fi
  else
    fail "PTY 交互式大菜单执行超时或报错（尾行：$(tail -n 20 "/tmp/wb_menu_${STAMP}.log" | tr '\n' ' ')）"
  fi
  # 清理本次菜单测试新产生的备份文件，保持测试机零残留
  after_bak="$(find /root -maxdepth 1 -type f -name 'wb-checkin-backup-*.tar.gz' 2>/dev/null | sort || true)"
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    if ! printf '%s\n' "$before_bak" | grep -qxF "$f"; then
      perm_b="$(stat -c '%a' "$f" 2>/dev/null || echo '')"
      if [ "$perm_b" = "600" ]; then
        pass "菜单备份压缩包权限为 600 且已自动清理测试残留"
      else
        fail "菜单备份压缩包权限异常：$perm_b"
      fi
      rm -f "$f"
    fi
  done <<< "$after_bak"
else
  printf '  [跳过] 未检测到 script(1) 工具，跳过 PTY 菜单测试\n'
fi

printf '=== 回归完成：通过 %d 项，失败 %d 项 ===\n' "$PASS" "$FAIL"
exit "$FAIL"
