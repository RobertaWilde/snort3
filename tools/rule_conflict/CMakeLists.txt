add_executable(snort_rule_conflict
    rule.h
    conflict.h
    rule_parser.cc
    conflict.cc
    rule_conflict.cc
)

install(TARGETS snort_rule_conflict
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
