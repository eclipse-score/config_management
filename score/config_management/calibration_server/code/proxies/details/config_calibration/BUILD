# *******************************************************************************
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
# *******************************************************************************

load("@rules_cc//cc:defs.bzl", "cc_library")
load("@score_baselibs//:bazel/unit_tests.bzl", "cc_gtest_unit_test", "cc_unit_test_suites_for_host_and_qnx")
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

cc_library(
    name = "config_calibration_binding",
    hdrs = ["config_calibration_proxy.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        "//score/config_management/lib/mw_com_types:config_calibration_type",
        "@score_communication//score/mw/com",
    ],
)

cc_library(
    name = "config_calibration_binding_fake",
    testonly = True,
    hdrs = ["fake/config_calibration_proxy.h"],
    features = COMPILER_WARNING_FEATURES,
    include_prefix = "score/config_management/calibration_server/code/proxies/details/config_calibration",
    strip_include_prefix = "fake",
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        "//score/config_management/lib/mw_com_types:config_calibration_type",
        "@score_baselibs//score/result",
        "@score_communication//score/mw/com",
    ],
)

cc_library(
    name = "config_calibration_proxy",
    srcs = ["config_calibration_proxy_impl.cpp"],
    hdrs = ["config_calibration_proxy_impl.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server/code:__subpackages__"],
    deps = [
        ":config_calibration_binding",
        "//score/config_management/calibration_server/code/proxies:interface",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "//score/config_management/config_provider/code/config_provider/factory:buffer_size_report",
        "//score/config_management/lib/mw_com_types:config_calibration_type",
        "@score_baselibs//score/language/futurecpp",
        "@score_baselibs//score/mw/log:frontend",
        "@score_communication//score/mw/com",
    ],
)

cc_library(
    name = "config_calibration_proxy_for_test",
    testonly = True,
    srcs = ["config_calibration_proxy_impl.cpp"],
    hdrs = ["config_calibration_proxy_impl.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":config_calibration_binding_fake",
        "//score/config_management/calibration_server/code/proxies:interface",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "//score/config_management/config_provider/code/config_provider/factory:buffer_size_report",
        "@score_baselibs//score/language/futurecpp",
        "@score_baselibs//score/mw/log:frontend",
    ],
)

cc_gtest_unit_test(
    name = "config_calibration_proxy_test",
    srcs = ["config_calibration_proxy_impl_test.cpp"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":config_calibration_proxy_for_test",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "@score_baselibs//score/mw/log:console",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [":config_calibration_proxy_test"],
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
)
