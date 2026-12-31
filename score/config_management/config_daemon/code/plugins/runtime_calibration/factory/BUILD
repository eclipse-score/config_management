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
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

alias(
    name = "runtime_calibration_factory",
    actual = "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/details:factory_impl",
    visibility = [
        "//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__",
    ],
)

cc_library(
    name = "interface",
    srcs = [
        "factory.cpp",
    ],
    hdrs = [
        "factory.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FFI"],
    visibility = [
        "//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__",
    ],
    deps = [
        "//score/config_management/config_daemon/code/data_model:parameterset_collection",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_enabler:interface",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:interface",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler:service_toggler_interface",
        "//score/config_management/config_daemon/code/services",
        "@score_communication//score/mw/service",
    ],
)

cc_library(
    name = "mock",
    testonly = True,
    hdrs = [
        "mock_factory.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__",
    ],
    deps = [
        ":interface",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler:service_toggler_mock",
        "//score/config_management/config_daemon/code/services:mock",
        "@googletest//:gtest",
    ],
)
