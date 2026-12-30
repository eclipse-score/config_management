# *******************************************************************************
# Copyright (c) 2025 Contributors to the Eclipse Foundation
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
    name = "score_calibration_update_observer_impl",
    srcs = ["score_calibration_update_observer_impl.cpp"],
    hdrs = ["score_calibration_update_observer_impl.h"],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FFI"],
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__"],
    deps = ["//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:interface"],
)

cc_gtest_unit_test(
    name = "score_calibration_update_observer_impl_test",
    srcs = ["score_calibration_update_observer_impl_test.cpp"],
    features = COMPILER_WARNING_FEATURES,
    deps = [":score_calibration_update_observer_impl"],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [":score_calibration_update_observer_impl_test"],
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__pkg__"],
)
