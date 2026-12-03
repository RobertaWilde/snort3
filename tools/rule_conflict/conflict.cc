#include "conflict.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <sstream>

static std::string norm_msg(std::string s)
{
    for (auto& c : s)
        c = (char)tolower((unsigned char)c);
    std::string out;
    bool ws = false;
    for (char c : s)
    {
        if (isspace((unsigned char)c))
        {
            ws = true;
            continue;
        }
        if (ws && !out.empty())
            out += ' ';
        ws = false;
        out += c;
    }
    return out;
}

static std::string group_key(const Rule& r)
{
    std::string sig;
    if (!r.content.empty())
        sig = "content:" + r.content;
    else if (!r.msg.empty())
        sig = "msg:" + norm_msg(r.msg);
    else
        return "";
    return r.proto + "|" + r.dst_port + "|" + sig;
}

static std::string threshold_desc(const Rule& r)
{
    std::ostringstream os;
    bool first = true;
    if (r.has_threshold)
    {
        os << "threshold: type " << (r.threshold.type.empty() ? "?" : r.threshold.type)
           << ", track " << (r.threshold.track.empty() ? "?" : r.threshold.track)
           << ", count " << r.threshold.count
           << ", seconds " << r.threshold.seconds;
        first = false;
    }
    if (r.has_det_filter)
    {
        if (!first)
            os << " | ";
        os << "detection_filter: track "
           << (r.det_filter.track.empty() ? "?" : r.det_filter.track)
           << ", count " << r.det_filter.count
           << ", seconds " << r.det_filter.seconds;
        first = false;
    }
    if (first)
        os << "(无阈值选项)";
    return os.str();
}

struct RatePart
{
    const Rule* rule;
    long count;
    long seconds;
};

static std::string bump_rev_and_tag(const Rule* keep, const std::vector<const Rule*>& dropped)
{
    std::string text = keep->raw;
    size_t p = text.find("rev:");
    if (p != std::string::npos)
    {
        size_t b = p + 4;
        while (b < text.size() && (text[b] == ' ')) ++b;
        size_t e = b;
        while (e < text.size() && isdigit((unsigned char)text[e])) ++e;
        if (e > b)
        {
            unsigned rev = (unsigned)strtoul(text.substr(b, e - b).c_str(), nullptr, 10);
            text.replace(b, e - b, std::to_string(rev + 1));
        }
    }
    std::ostringstream meta;
    meta << " metadata:merged_from ";
    for (size_t i = 0; i < dropped.size(); ++i)
    {
        if (i) meta << ", merged_from ";
        meta << dropped[i]->sid;
    }
    meta << ";";
    size_t close = text.rfind(')');
    if (close != std::string::npos)
        text.insert(close, meta.str());
    return text;
}

static void analyze_cluster(std::vector<const Rule*>& cluster,
    std::vector<Conflict>& out)
{
    std::vector<RatePart> detect_parts, limit_parts;
    std::vector<const Rule*> unthrottled;
    for (const Rule* r : cluster)
    {
        if (r->has_det_filter)
            detect_parts.push_back({r, r->det_filter.count, r->det_filter.seconds});
        if (r->has_threshold && (r->threshold.type == "both" || r->threshold.type == "threshold"))
            detect_parts.push_back({r, r->threshold.count, r->threshold.seconds});
        if (r->has_threshold && r->threshold.type == "limit")
            limit_parts.push_back({r, r->threshold.count, r->threshold.seconds});
        if (!r->throttled())
            unthrottled.push_back(r);
    }

    bool stacking = detect_parts.size() >= 2 || limit_parts.size() >= 2;
    bool shadowed = !unthrottled.empty() && (!detect_parts.empty() || !limit_parts.empty());
    if (!stacking && !shadowed)
        return;

    Conflict c;
    c.id = (unsigned)out.size() + 1;
    if (stacking && shadowed)
        c.kind = "threshold_stacking+shadowed";
    else if (stacking)
        c.kind = "threshold_stacking";
    else
        c.kind = "threshold_shadowed";

    const Rule* g = cluster.front();
    std::ostringstream gd;
    gd << "proto=" << g->proto << " dst_port=" << g->dst_port;
    if (!g->content.empty())
        gd << " content=\"" << g->content << "\"";
    else
        gd << " msg=\"" << g->msg << "\"";
    c.group_desc = gd.str();

    for (const Rule* r : cluster)
    {
        c.rules.push_back(r);
        c.threshold_descs.push_back(threshold_desc(*r));
    }

    if (detect_parts.size() >= 2)
    {
        auto best = std::min_element(detect_parts.begin(), detect_parts.end(),
            [](const RatePart& a, const RatePart& b)
            { return a.count != b.count ? a.count < b.count : a.seconds < b.seconds; });
        std::ostringstream os;
        os << "叠加后的实际检测阈值: 每 " << best->seconds << " 秒命中 "
           << best->count << " 次即触发告警（多条规则各自独立计数，取最小值，源自 sid "
           << best->rule->sid << "；其余规则更严格的阈值被架空）";
        c.effective_lines.push_back(os.str());
    }
    if (limit_parts.size() >= 2)
    {
        long total = 0;
        for (const auto& p : limit_parts)
            total += p.count;
        std::ostringstream os;
        os << "叠加后的实际告警上限: 合计 " << total << " 次/窗口（各 limit 规则限额累加: ";
        for (size_t i = 0; i < limit_parts.size(); ++i)
        {
            if (i) os << " + ";
            os << limit_parts[i].count << "/" << limit_parts[i].seconds << "s(sid "
               << limit_parts[i].rule->sid << ")";
        }
        os << "），高于任一单条规则的预期限额";
        c.effective_lines.push_back(os.str());
    }
    if (shadowed)
    {
        std::ostringstream os;
        os << "存在未配置阈值的同类规则 sid ";
        for (size_t i = 0; i < unthrottled.size(); ++i)
        {
            if (i) os << ", ";
            os << unthrottled[i]->sid;
        }
        os << "：每次命中都会告警，同组所有阈值被完全绕过，实际阈值 = 1 次命中即告警";
        c.effective_lines.push_back(os.str());
    }

    const Rule* keep = nullptr;
    if (!detect_parts.empty())
        keep = std::min_element(detect_parts.begin(), detect_parts.end(),
            [](const RatePart& a, const RatePart& b)
            { return a.count != b.count ? a.count < b.count : a.seconds < b.seconds; })->rule;
    else if (!limit_parts.empty())
        keep = std::min_element(limit_parts.begin(), limit_parts.end(),
            [](const RatePart& a, const RatePart& b)
            { return a.count != b.count ? a.count < b.count : a.seconds < b.seconds; })->rule;
    else
        keep = cluster.front();

    std::vector<const Rule*> dropped;
    for (const Rule* r : cluster)
        if (r != keep)
            dropped.push_back(r);

    std::ostringstream ms;
    ms << "建议合并为一条规则：保留 sid " << keep->sid << "（阈值最严格），删除冗余 sid ";
    for (size_t i = 0; i < dropped.size(); ++i)
    {
        if (i) ms << ", ";
        ms << dropped[i]->sid;
    }
    ms << "（或移除其 threshold/detection_filter 选项，仅保留一条限流规则）";
    c.merge_suggestion = ms.str();
    c.merged_rule = bump_rev_and_tag(keep, dropped);
    out.push_back(c);
}

std::vector<Conflict> detect_conflicts(const std::vector<Rule>& rules,
    unsigned long sid_window)
{
    std::map<std::string, std::vector<const Rule*>> groups;
    for (const auto& r : rules)
    {
        if (r.sid == 0)
            continue;
        std::string key = group_key(r);
        if (key.empty())
            continue;
        groups[key].push_back(&r);
    }

    std::vector<Conflict> out;
    for (auto& kv : groups)
    {
        auto& members = kv.second;
        if (members.size() < 2)
            continue;
        std::sort(members.begin(), members.end(),
            [](const Rule* a, const Rule* b) { return a->sid < b->sid; });

        std::vector<const Rule*> cluster;
        unsigned long prev = 0;
        for (const Rule* r : members)
        {
            if (!cluster.empty() && sid_window > 0 && r->sid - prev > sid_window)
            {
                if (cluster.size() >= 2)
                    analyze_cluster(cluster, out);
                cluster.clear();
            }
            cluster.push_back(r);
            prev = r->sid;
        }
        if (cluster.size() >= 2)
            analyze_cluster(cluster, out);
    }
    for (size_t i = 0; i < out.size(); ++i)
        out[i].id = (unsigned)i + 1;
    return out;
}
