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
    name = "factory",
    srcs = ["factory.cpp"],
    hdrs = ["factory.h"],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        "//score/config_management/calibration_server/code/factory:interface",
        "//score/config_management/calibration_server/code/proxies/details/config_calibration:config_calibration_proxy",
        "//score/config_management/calibration_server/code/request_handler/details:request_handler",
        "//score/config_management/calibration_server/code/rest_controller/details:rest_controller",
        "//score/config_management/config_provider:config_provider_factory_impl",
        "//score/config_management/config_provider/code/config_provider/factory:buffer_size_report",
        "//score/config_management/config_provider/code/config_provider/factory:semi_dynamic_single_instantiation_strategy",
        "//score/config_management/lib/parameter_set_json_serializer/details:parameter_set_json_serializer_impl",
        "@score_baselibs//score/json",
        "@score_baselibs//score/language/futurecpp",
        "@score_communication//score/mw/service:factory",
    ],
)

cc_gtest_unit_test(
    name = "factory_test",
    srcs = ["factory_test.cpp"],
    features = COMPILER_WARNING_FEATURES,
    deps = [
        ":factory",
        "//score/config_management/calibration_server/code/error",
        "//score/config_management/calibration_server/code/proxies:mock",
        "//score/config_management/config_provider:config_provider_mock",
        "@score_baselibs//score/json:mock",
        "@score_baselibs//score/language/futurecpp",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [
        ":factory_test",
    ],
    visibility = [
        "//score/config_management/calibration_server:__subpackages__",
    ],
)
