#!/bin/bash
# preseed 命令静态检查：模拟 debconf-set-selections 的合并规则，
# 检查每条 command 是否完整、是否有裸露的 #、语法是否正确。
# 用法: seed_lint.sh [debian.cfg]
set -u
cfg=${1:-debian.cfg}
fail=0

merged=$(awk '
  /^#/ { next }
  /^[[:space:]]*$/ { next }
  { if ($0 ~ /\\[[:space:]]*$/) { sub(/[[:space:]]*\\[[:space:]]*$/, " "); buf = buf $0; next }
    else { print buf $0; buf = "" } }
  END { if (buf != "") print buf }
' "$cfg")

while IFS= read -r line; do
  case "$line" in
    "d-i preseed/early_command string "*|"d-i partman/early_command string "*|"d-i preseed/late_command string "*)
      q=${line#d-i }; q=${q%% *}
      cmd=${line#*command string }
      # 1) 裸露 # 检查（引号外的 # 会把后续内容变成注释）
      bare=$(python3 - "$cmd" <<'PY'
import sys
s=sys.argv[1]; ds=dd=0; out=[]; i=0
while i < len(s):
    c=s[i]
    if c=="'" and dd==0: ds^=1
    elif c=='"' and ds==0: dd^=1
    elif c=='#' and ds==0 and dd==0: out.append(i)
    elif c=='\\' and dd==0: i+=1
    i+=1
print(",".join(map(str,out)))
PY
)
      # 2) 语法检查（优先 dash，缺省回退 sh）
      printf '%s\n' "$cmd" > /tmp/_lint_cmd.sh
      lint_sh=$(command -v dash 2>/dev/null || command -v sh)
      if "$lint_sh" -n /tmp/_lint_cmd.sh 2>/tmp/_lint_err; then syn=OK; else syn=FAIL; fail=1; fi
      # 3) 关键步骤存在性（仅 late_command）
      keys=""
      if [ "$q" = preseed/late_command ]; then
        for k in 'ensure-btrfs-zstd' 'PermitRootLogin' 'fix-eth-name'; do
          printf '%s' "$cmd" | grep -q -- "$k" || { keys="$keys 缺少:$k"; fail=1; }
        done
      fi
      if [ -n "$bare" ]; then
        echo "FAIL $q: 裸露的 # 在位置 [$bare]，会截断命令"
        echo "     上下文: ...$(printf '%s' "$cmd" | cut -c$(( ${bare%%,*} > 60 ? ${bare%%,*}-60 : 1 ))-$(( ${bare%%,*} + 60 )))..."
        fail=1
      fi
      printf '%-26s 长度=%-5s 语法=%s %s\n' "$q" "${#cmd}" "$syn" "$keys"
      [ "$syn" = FAIL ] && cat /tmp/_lint_err
      ;;
  esac
done <<< "$merged"

rm -f /tmp/_lint_cmd.sh /tmp/_lint_err
if [ "$fail" = 0 ]; then echo "=== preseed lint: PASS ==="; else echo "=== preseed lint: FAIL ==="; fi
exit $fail
