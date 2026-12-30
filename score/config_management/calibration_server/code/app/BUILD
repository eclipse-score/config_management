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
    name = "app",
    srcs = [
        "calibration_server.cpp",
    ],
    hdrs = [
        "calibration_server.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/calibration_server/code:__pkg__",
    ],
    deps = [
        "//score/config_management/calibration_server/code/factory:interface",
        "//score/config_management/calibration_server/code/proxies:interface",
        "//score/config_management/calibration_server/code/rest_controller:interface",
        "@score_baselibs//score/concurrency",
        "@score_baselibs//score/mw/log:frontend",
        "@score_lifecycle//score/launch_manager:application_cc",
    ],
)

cc_library(
    name = "app_for_unit_test",
    testonly = True,
    srcs = [
        "calibration_server.cpp",
    ],
    hdrs = [
        "calibration_server.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/calibration_server/code:__pkg__",
    ],
    deps = [
        "//score/config_management/calibration_server/code/factory:interface",
        "//score/config_management/calibration_server/code/proxies:interface",
        "//score/config_management/calibration_server/code/rest_controller:interface",
        "@score_baselibs//score/concurrency",
        "@score_baselibs//score/mw/log:frontend",
        "@score_lifecycle//score/launch_manager:application_cc",
    ],
)

cc_gtest_unit_test(
    name = "calibration_server_test",
    testonly = True,
    srcs = [
        "calibration_server_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/calibration_server/code:__pkg__",
    ],
    deps = [
        ":app_for_unit_test",
        "//score/config_management/calibration_server/code/factory:factory_mock",
        "//score/config_management/calibration_server/code/proxies:mock",
        "//score/config_management/calibration_server/code/request_handler:mock",
        "//score/config_management/calibration_server/code/rest_controller:mock",
        "//score/config_management/config_provider:config_provider_mock",
        "@score_baselibs//score/language/futurecpp",
        "@score_communication//score/mw/service:factory",
        "@score_communication//score/mw/service:find_service_strategy",
        "@score_lifecycle//score/launch_manager:applicationcontext_cc",
        "@score_lifecycle//score/launch_manager:mock_lifecycle_cc",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [
        ":calibration_server_test",
    ],
    visibility = [
        "//score/config_management/calibration_server:__subpackages__",
    ],
)
