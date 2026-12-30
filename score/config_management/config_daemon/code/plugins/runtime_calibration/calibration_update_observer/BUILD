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

cc_library(
    name = "interface",
    hdrs = [
        "calibration_update_observer.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FFI"],
    visibility = [
        "//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__",
    ],
)

cc_library(
    name = "mock",
    testonly = True,
    hdrs = [
        "calibration_update_observer_mock.h",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = [
        "//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__",
    ],
    deps = [
        ":interface",
        "@googletest//:gtest",
    ],
)

alias(
    name = "calibration_update_observer_impl",
    actual = "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/details:score_calibration_update_observer_impl",
    visibility = [
        "//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__",
    ],
)
