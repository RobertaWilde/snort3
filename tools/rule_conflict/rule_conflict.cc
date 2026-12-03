#include "conflict.h"
#include "rule.h"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static void usage(const char* prog)
{
    std::cout <<
        "用法: " << prog << " [选项] <rules文件> [更多rules文件...]\n"
        "\n"
        "Snort 3 规则选项冲突检测工具：在同一攻击特征（协议/端口/内容）且同一\n"
        "sid 范围内，检测 threshold / detection_filter 阈值叠加与阈值被绕过\n"
        "的冲突，给出叠加后的实际阈值与合并建议。\n"
        "\n"
        "选项:\n"
        "  --sid-window N   判定为同一 sid 范围的最大间隔 (默认 100, 0 表示不限)\n"
        "  --json           以 JSON 格式输出冲突报告\n"
        "  --out FILE       将报告写入文件（默认输出到 stdout）\n"
        "  --help           显示本帮助\n"
        "\n"
        "退出码: 0 = 未检出冲突; 1 = 检出冲突; 2 = 参数或文件错误\n";
}

static std::string json_escape(const std::string& s)
{
    std::string out;
    for (char c : s)
    {
        switch (c)
        {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\t': out += "\\t"; break;
        default: out += c;
        }
    }
    return out;
}

static void print_text(std::ostream& os, const std::vector<std::string>& files,
    size_t rule_count, const std::vector<Conflict>& conflicts)
{
    os << "================ Snort 规则冲突报告 ================\n";
    os << "分析文件: ";
    for (size_t i = 0; i < files.size(); ++i)
        os << (i ? ", " : "") << files[i];
    os << "\n解析规则: " << rule_count << " 条\n";
    os << "检出冲突: " << conflicts.size() << " 组\n\n";

    for (const auto& c : conflicts)
    {
        os << "[冲突 #" << c.id << "] 类型: " << c.kind << "\n";
        os << "  攻击特征: " << c.group_desc << "\n";
        os << "  涉及规则:\n";
        for (size_t i = 0; i < c.rules.size(); ++i)
        {
            const Rule* r = c.rules[i];
            os << "    - sid " << r->sid << " (rev " << r->rev << ") @ "
               << r->file << ":" << r->line << "  " << c.threshold_descs[i] << "\n";
        }
        for (const auto& line : c.effective_lines)
            os << "  " << line << "\n";
        os << "  合并建议: " << c.merge_suggestion << "\n";
        os << "  合并后规则示例: " << c.merged_rule << "\n\n";
    }

    if (conflicts.empty())
        os << "未检出冲突。\n";
}

static void print_json(std::ostream& os, const std::vector<std::string>& files,
    size_t rule_count, const std::vector<Conflict>& conflicts)
{
    os << "{\n  \"files\": [";
    for (size_t i = 0; i < files.size(); ++i)
        os << (i ? ", " : "") << "\"" << json_escape(files[i]) << "\"";
    os << "],\n  \"rules_parsed\": " << rule_count << ",\n";
    os << "  \"conflict_count\": " << conflicts.size() << ",\n";
    os << "  \"conflict_free\": " << (conflicts.empty() ? "true" : "false") << ",\n";
    os << "  \"conflicts\": [\n";
    for (size_t i = 0; i < conflicts.size(); ++i)
    {
        const Conflict& c = conflicts[i];
        os << "    {\n";
        os << "      \"id\": " << c.id << ",\n";
        os << "      \"type\": \"" << c.kind << "\",\n";
        os << "      \"group\": \"" << json_escape(c.group_desc) << "\",\n";
        os << "      \"rules\": [\n";
        for (size_t j = 0; j < c.rules.size(); ++j)
        {
            const Rule* r = c.rules[j];
            os << "        {\"sid\": " << r->sid << ", \"rev\": " << r->rev
               << ", \"file\": \"" << json_escape(r->file) << "\", \"line\": " << r->line
               << ", \"threshold\": \"" << json_escape(c.threshold_descs[j]) << "\"}"
               << (j + 1 < c.rules.size() ? "," : "") << "\n";
        }
        os << "      ],\n";
        os << "      \"effective_threshold\": [";
        for (size_t j = 0; j < c.effective_lines.size(); ++j)
            os << (j ? ", " : "") << "\"" << json_escape(c.effective_lines[j]) << "\"";
        os << "],\n";
        os << "      \"merge_suggestion\": \"" << json_escape(c.merge_suggestion) << "\",\n";
        os << "      \"merged_rule\": \"" << json_escape(c.merged_rule) << "\"\n";
        os << "    }" << (i + 1 < conflicts.size() ? "," : "") << "\n";
    }
    os << "  ]\n}\n";
}

int main(int argc, char* argv[])
{
    unsigned long sid_window = 100;
    bool json = false;
    std::string out_path;
    std::vector<std::string> files;

    for (int i = 1; i < argc; ++i)
    {
        std::string a = argv[i];
        if (a == "--help" || a == "-h")
        {
            usage(argv[0]);
            return 0;
        }
        else if (a == "--json")
            json = true;
        else if (a == "--sid-window" && i + 1 < argc)
            sid_window = strtoul(argv[++i], nullptr, 10);
        else if (a == "--out" && i + 1 < argc)
            out_path = argv[++i];
        else if (!a.empty() && a[0] == '-')
        {
            std::cerr << "未知选项: " << a << "\n";
            usage(argv[0]);
            return 2;
        }
        else
            files.push_back(a);
    }

    if (files.empty())
    {
        usage(argv[0]);
        return 2;
    }

    std::vector<Rule> rules;
    for (const auto& f : files)
    {
        std::string err;
        if (!parse_rule_file(f, rules, err))
        {
            std::cerr << "错误: " << err << "\n";
            return 2;
        }
    }

    std::vector<Conflict> conflicts = detect_conflicts(rules, sid_window);

    std::ostringstream report;
    if (json)
        print_json(report, files, rules.size(), conflicts);
    else
        print_text(report, files, rules.size(), conflicts);

    if (!out_path.empty())
    {
        std::ofstream out(out_path);
        if (!out)
        {
            std::cerr << "错误: 无法写入 " << out_path << "\n";
            return 2;
        }
        out << report.str();
    }
    else
        std::cout << report.str();

    return conflicts.empty() ? 0 : 1;
}
