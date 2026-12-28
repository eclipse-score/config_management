load("@rules_cc//cc:defs.bzl", "cc_library")
load("@score_baselibs//:bazel/unit_tests.bzl", "cc_gtest_unit_test", "cc_unit_test_suites_for_host_and_qnx")
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

cc_library(
    name = "demo_json_plugin_impl",
    srcs = [
        "demo_json_plugin_impl.cpp",
    ],
    hdrs = [
        "demo_json_plugin_impl.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/config_daemon/code:__subpackages__",
        "@@//:__subpackages__",
    ],
    deps = [
        "//score/config_management/config_daemon/code/plugins:plugin",
        "//score/config_management/config_daemon/code/plugins/demo_json/parameter_loader/details:demo_parameter_loader_impl",
        "@score_baselibs//score/json",
        "@score_baselibs//score/mw/log:frontend",
    ],
)

cc_gtest_unit_test(
    name = "demo_json_plugin_impl_test",
    srcs = [
        "demo_json_plugin_impl_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon:__subpackages__"],
    deps = [
        ":demo_json_plugin_impl",
        "//score/config_management/config_daemon/code/data_model:parameterset_collection_manager_mock",
        "//score/config_management/config_daemon/code/data_model/details:parameterset_collection_impl",
        "//score/config_management/config_daemon/code/initial_qualifier_container:mock",
        "@score_baselibs//score/json",
        "@score_baselibs//score/json:json_literals",
        "@score_baselibs//score/json:mock",
        "@score_baselibs//score/mw/log:console",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [":demo_json_plugin_impl_test"],
    visibility = ["//score/config_management/config_daemon/code/plugins/demo_json:__pkg__"],
)
