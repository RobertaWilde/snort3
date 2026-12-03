# snort_rule_conflict

Snort 3 规则选项冲突检测工具。当同一攻击在规则集中存在多条规则、且各自
携带 `threshold` / `detection_filter` 阈值选项时，这些阈值会互相干扰
（叠加或彼此绕过），导致告警"时有时无"。本工具在不改动现有规则语法的
前提下对规则文件做静态分析，检出此类冲突并给出合并建议。

## 构建

随 Snort 一起构建（已加入 `tools/CMakeLists.txt`），或单独编译：

    c++ -std=c++17 -O2 rule_parser.cc conflict.cc rule_conflict.cc -o snort_rule_conflict

## 用法

    snort_rule_conflict [--sid-window N] [--json] [--out FILE] <rules文件>...

- 同一攻击特征按 `协议 + 目的端口 + 首条 content（无 content 时取 msg）` 归组；
- 同组内 sid 间隔不超过 `--sid-window`（默认 100，0 表示不限）的规则视为同一
  sid 范围；
- 检出三类冲突：
  - `threshold_stacking`：多条限流规则叠加，实际检测阈值取最小 count，
    limit 类告警上限为各规则 count 累加；
  - `threshold_shadowed`：同组存在未配置阈值的规则，所有阈值被绕过；
- 报告包含：涉及规则（sid/rev/文件/行号）、叠加后的实际阈值、合并建议及
  合并后的规则示例（保留最严格阈值，rev+1，metadata 记录被合并的 sid）；
- 退出码：0 = 无冲突，1 = 检出冲突，2 = 参数/文件错误。

## 测试

    tests/run_tests.sh

覆盖 3 组冲突规则集（detection_filter 叠加、threshold limit 叠加 + 未限流
绕过、threshold both 与 detection_filter 混合叠加）与 1 组无冲突规则集
（零误报）。
