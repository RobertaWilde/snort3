#include "rule.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

static std::string trim(const std::string& s)
{
    size_t b = 0, e = s.size();
    while (b < e && isspace((unsigned char)s[b])) ++b;
    while (e > b && isspace((unsigned char)s[e - 1])) --e;
    return s.substr(b, e - b);
}

static std::string strip_comment(const std::string& s)
{
    bool in_quote = false;
    int depth = 0;
    for (size_t i = 0; i < s.size(); ++i)
    {
        char c = s[i];
        if (c == '\\' && i + 1 < s.size()) { ++i; continue; }
        if (c == '"') in_quote = !in_quote;
        else if (!in_quote)
        {
            if (c == '(') ++depth;
            else if (c == ')' && depth > 0) --depth;
            else if (c == '#' && depth == 0) return s.substr(0, i);
        }
    }
    return s;
}

static std::string unquote(std::string v)
{
    v = trim(v);
    if (!v.empty() && v[0] == '!')
        v = trim(v.substr(1));
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"')
        v = v.substr(1, v.size() - 2);
    std::string out;
    out.reserve(v.size());
    for (size_t i = 0; i < v.size(); ++i)
    {
        if (v[i] == '\\' && i + 1 < v.size())
            out += v[++i];
        else
            out += v[i];
    }
    return out;
}

static std::vector<std::string> split_options(const std::string& body)
{
    std::vector<std::string> out;
    std::string cur;
    bool in_quote = false;
    for (size_t i = 0; i < body.size(); ++i)
    {
        char c = body[i];
        if (c == '\\' && i + 1 < body.size())
        {
            cur += c;
            cur += body[++i];
            continue;
        }
        if (c == '"') in_quote = !in_quote;
        if (c == ';' && !in_quote)
        {
            out.push_back(cur);
            cur.clear();
        }
        else
            cur += c;
    }
    if (!trim(cur).empty())
        out.push_back(cur);
    return out;
}

static RuleOption parse_option(const std::string& text)
{
    RuleOption opt;
    bool in_quote = false;
    size_t colon = std::string::npos;
    for (size_t i = 0; i < text.size(); ++i)
    {
        char c = text[i];
        if (c == '\\' && i + 1 < text.size()) { ++i; continue; }
        if (c == '"') in_quote = !in_quote;
        else if (c == ':' && !in_quote) { colon = i; break; }
    }
    if (colon == std::string::npos)
    {
        opt.key = trim(text);
    }
    else
    {
        opt.key = trim(text.substr(0, colon));
        opt.value = unquote(text.substr(colon + 1));
    }
    return opt;
}

static void parse_threshold_fields(const std::string& value,
    std::string& type, std::string& track, long& count, long& seconds)
{
    std::stringstream ss(value);
    std::string field;
    while (getline(ss, field, ','))
    {
        field = trim(field);
        std::string key, val;
        size_t p = field.find_first_of(": \t");
        if (p == std::string::npos)
            continue;
        key = field.substr(0, p);
        val = trim(field.substr(p + 1));
        if (key == "type") type = val;
        else if (key == "track") track = val;
        else if (key == "count") count = strtol(val.c_str(), nullptr, 10);
        else if (key == "seconds") seconds = strtol(val.c_str(), nullptr, 10);
    }
}

static void extract(Rule& r)
{
    for (const auto& o : r.options)
    {
        if (o.key == "sid") r.sid = strtoul(o.value.c_str(), nullptr, 10);
        else if (o.key == "gid") r.gid = (unsigned)strtoul(o.value.c_str(), nullptr, 10);
        else if (o.key == "rev") r.rev = (unsigned)strtoul(o.value.c_str(), nullptr, 10);
        else if (o.key == "msg") r.msg = o.value;
        else if (o.key == "classtype") r.classtype = o.value;
        else if (o.key == "flow") r.flow = o.value;
        else if (o.key == "content" && r.content.empty()) r.content = o.value;
        else if (o.key == "threshold")
        {
            r.has_threshold = true;
            parse_threshold_fields(o.value, r.threshold.type, r.threshold.track,
                r.threshold.count, r.threshold.seconds);
        }
        else if (o.key == "detection_filter")
        {
            r.has_det_filter = true;
            std::string dummy;
            parse_threshold_fields(o.value, dummy, r.det_filter.track,
                r.det_filter.count, r.det_filter.seconds);
        }
    }
}

static bool parse_rule_text(const std::string& text, const std::string& file,
    unsigned line, Rule& r)
{
    size_t open = text.find('(');
    size_t close = text.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close <= open)
        return false;

    std::string header = trim(text.substr(0, open));
    std::istringstream hs(header);
    if (!(hs >> r.action >> r.proto >> r.src >> r.src_port >> r.dir >> r.dst >> r.dst_port))
        return false;
    if (r.dir != "->" && r.dir != "<>")
        return false;

    r.file = file;
    r.line = line;
    r.raw = trim(text);
    for (const auto& piece : split_options(text.substr(open + 1, close - open - 1)))
    {
        RuleOption opt = parse_option(piece);
        if (!opt.key.empty())
            r.options.push_back(opt);
    }
    extract(r);
    return true;
}

bool parse_rule_file(const std::string& path, std::vector<Rule>& rules, std::string& err)
{
    std::ifstream in(path);
    if (!in)
    {
        err = "cannot open " + path;
        return false;
    }
    std::string logical, line;
    unsigned start_line = 0, lineno = 0;
    while (getline(in, line))
    {
        ++lineno;
        std::string cleaned = trim(strip_comment(line));
        bool cont = !cleaned.empty() && cleaned.back() == '\\';
        if (cont)
            cleaned.pop_back();
        if (logical.empty())
            start_line = lineno;
        logical += cleaned;
        if (cont)
        {
            logical += ' ';
            continue;
        }
        logical = trim(logical);
        if (!logical.empty())
        {
            Rule r;
            if (parse_rule_text(logical, path, start_line, r))
                rules.push_back(r);
        }
        logical.clear();
    }
    return true;
}
