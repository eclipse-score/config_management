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
    name = "input_validator",
    srcs = [
        "input_validator_impl.cpp",
    ],
    hdrs = [
        "input_validator_impl.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        "//score/config_management/calibration_server/code/error",
        "@score_baselibs//score/json",
        "@score_baselibs//score/json:json_serializer",
        "@score_baselibs//score/mw/log:frontend",
    ],
)

cc_gtest_unit_test(
    name = "input_validator_test",
    testonly = True,
    srcs = [
        "input_validator_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":input_validator",
        "//score/config_management/calibration_server/code/error",
        "//score/config_management/config_provider:config_provider_mock",
        "@score_baselibs//score/json:json_parser",
        "@score_baselibs//score/json:mock",
        "@score_baselibs//score/mw/log:console",
        "@score_baselibs//score/mw/log:recorder_mock",
    ],
)

cc_library(
    name = "log_updated_parameters_handler",
    srcs = [
        "log_updated_parameters_handler_impl.cpp",
    ],
    hdrs = [
        "log_updated_parameters_handler_impl.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        "@score_baselibs//score/concurrency:interruptible_wait",
        "@score_baselibs//score/json",
        "@score_baselibs//score/mw/log:frontend",
    ],
)

cc_gtest_unit_test(
    name = "log_updated_parameters_handler_test",
    testonly = True,
    srcs = [
        "log_updated_parameters_handler_impl_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":log_updated_parameters_handler",
        "@score_baselibs//score/json:mock",
        "@score_baselibs//score/mw/log:console",
        "@score_baselibs//score/mw/log:recorder_mock",
    ],
)

cc_library(
    name = "request_handler",
    srcs = [
        "request_handler_impl.cpp",
    ],
    hdrs = [
        "request_handler_impl.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":input_validator",
        ":log_updated_parameters_handler",
        "//score/config_management/calibration_server/code/error",
        "//score/config_management/calibration_server/code/proxies:interface",
        "//score/config_management/calibration_server/code/request_handler:interface",
        "//score/config_management/config_provider:config_provider_interface",
        "//score/config_management/lib/parameter_set_json_serializer",
        "@score_baselibs//score/filesystem",
        "@score_baselibs//score/json:json_parser",
        "@score_baselibs//score/mw/log:frontend",
    ],
)

cc_gtest_unit_test(
    name = "request_handler_test",
    testonly = True,
    srcs = [
        "request_handler_impl_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":request_handler",
        "//score/config_management/calibration_server/code/error",
        "//score/config_management/calibration_server/code/proxies:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "//score/config_management/config_provider:config_provider_mock",
        "//score/config_management/lib/parameter_set_json_serializer:mock",
        "//score/config_management/lib/parameter_set_json_serializer/error",
        "@score_baselibs//score/filesystem:mock",
        "@score_baselibs//score/json:json_parser",
        "@score_baselibs//score/json:mock",
        "@score_baselibs//score/mw/log:console",
        "@score_baselibs//score/mw/log:recorder_mock",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [
        ":input_validator_test",
        ":log_updated_parameters_handler_test",
        ":request_handler_test",
    ],
    visibility = [
        "//score/config_management/calibration_server:__subpackages__",
    ],
)
