#ifndef RULE_CONFLICT_CONFLICT_H
#define RULE_CONFLICT_CONFLICT_H

#include "rule.h"

#include <string>
#include <vector>

struct Conflict
{
    unsigned id = 0;
    std::string kind;
    std::string group_desc;
    std::vector<const Rule*> rules;
    std::vector<std::string> threshold_descs;
    std::vector<std::string> effective_lines;
    std::string merge_suggestion;
    std::string merged_rule;
};

std::vector<Conflict> detect_conflicts(const std::vector<Rule>& rules,
    unsigned long sid_window);

#endif
