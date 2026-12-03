#!/usr/bin/env bash
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="${SNORT_RULE_CONFLICT:-}"
if [ -z "$bin" ]; then
    bin="$here/build/snort_rule_conflict"
    mkdir -p "$here/build"
    cxx="${CXX:-c++}"
    "$cxx" -std=c++17 -O2 -Wall -Wextra "$here"/../rule_parser.cc "$here"/../conflict.cc \
        "$here"/../rule_conflict.cc -o "$bin" || { echo "BUILD FAIL"; exit 2; }
fi

fail=0
check() { # name expect_exit must_match...
    local name="$1" want="$2"; shift 2
    local out rc
    out="$("$bin" "$here/$name.rules" 2>&1)"; rc=$?
    if [ "$rc" -ne "$want" ]; then
        echo "FAIL $name: exit $rc != $want"; echo "$out"; fail=1; return
    fi
    for pat in "$@"; do
        if ! grep -qF "$pat" <<<"$out"; then
            echo "FAIL $name: missing pattern: $pat"; echo "$out"; fail=1; return
        fi
    done
    echo "PASS $name"
}

check conflict_set1 1 "4000001" "4000002" "threshold_stacking" \
    "叠加后的实际检测阈值: 每 60 秒命中 3 次即触发告警" "合并建议" "merged_from"
check conflict_set2 1 "4000101" "4000102" "4000103" \
    "叠加后的实际告警上限: 合计 3 次/窗口" "实际阈值 = 1 次命中即告警"
check conflict_set3 1 "4000201" "4000205" \
    "叠加后的实际检测阈值: 每 30 秒命中 5 次即触发告警"
check clean_set 0 "未检出冲突。"

if [ "$fail" -eq 0 ]; then
    echo "ALL TESTS PASSED"
else
    echo "TESTS FAILED"
fi
exit "$fail"
