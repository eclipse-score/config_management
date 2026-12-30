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
    name = "rest_controller",
    srcs = [
        "rest_controller_impl.cpp",
    ],
    hdrs = [
        "rest_controller_impl.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    implementation_deps = [
        "@crowcpp//:crow",
    ],
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        "//score/config_management/calibration_server/code/error",
        "//score/config_management/calibration_server/code/request_handler:interface",
        "//score/config_management/calibration_server/code/rest_controller:interface",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "//score/config_management/config_provider:config_provider_interface",
        "@score_baselibs//score/mw/log:frontend",
        "@score_baselibs//score/os:socket",
    ],
)

cc_gtest_unit_test(
    name = "rest_controller_test",
    testonly = True,
    srcs = [
        "rest_controller_impl_test.cpp",
    ],
    visibility = ["//score/config_management/calibration_server:__subpackages__"],
    deps = [
        ":rest_controller",
        "//score/config_management/calibration_server/code/error",
        "//score/config_management/calibration_server/code/request_handler:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "@crowcpp//:crow",
        "@score_baselibs//score/mw/log:console",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [
        ":rest_controller_test",
    ],
    visibility = [
        "//score/config_management/calibration_server:__subpackages__",
    ],
)
