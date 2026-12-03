#ifndef RULE_CONFLICT_RULE_H
#define RULE_CONFLICT_RULE_H

#include <string>
#include <vector>

struct RuleOption
{
    std::string key;
    std::string value;
};

struct ThresholdOpt
{
    std::string type;
    std::string track;
    long count = 0;
    long seconds = 0;
};

struct DetFilterOpt
{
    std::string track;
    long count = 0;
    long seconds = 0;
};

struct Rule
{
    std::string file;
    unsigned line = 0;
    std::string action, proto, src, src_port, dir, dst, dst_port;
    std::vector<RuleOption> options;
    unsigned gid = 1;
    unsigned long sid = 0;
    unsigned rev = 0;
    std::string msg, classtype, content, flow;
    bool has_threshold = false;
    ThresholdOpt threshold;
    bool has_det_filter = false;
    DetFilterOpt det_filter;
    std::string raw;

    bool throttled() const
    { return has_threshold || has_det_filter; }
};

bool parse_rule_file(const std::string& path, std::vector<Rule>& rules, std::string& err);

#endif
