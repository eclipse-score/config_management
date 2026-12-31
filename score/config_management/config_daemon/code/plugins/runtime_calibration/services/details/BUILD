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
load("@score_baselibs//:bazel/unit_tests.bzl", "cc_gtest_unit_test")
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

cc_library(
    name = "config_calibration_service_reactor_impl",
    srcs = ["config_calibration_service_reactor_impl.cpp"],
    hdrs = ["config_calibration_service_reactor_impl.h"],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FFI"],
    visibility = [
        "//score/config_management/config_daemon/code:__subpackages__",
    ],
    deps = [
        "//score/config_management/config_daemon/code/data_model:parameterset_collection",
        "//score/config_management/config_daemon/code/data_model/error",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:interface",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services:config_calibration_service_reactor",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/error",
        "//score/config_management/config_daemon/code/services",
        "@score_baselibs//score/mw/log:frontend",
    ],
)

cc_gtest_unit_test(
    name = "unit_test",
    srcs = [
        "config_calibration_service_reactor_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon/code:__subpackages__"],
    deps = [
        ":config_calibration_service_reactor_impl",
        "//score/config_management/config_daemon/code/data_model:parameterset_collection_mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:mock",
        "//score/config_management/config_daemon/code/services:mock",
        "@googletest//:gtest",
        "@score_baselibs//score/mw/log:console",
    ],
)
