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
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

cc_library(
    name = "project_factory_impl",
    srcs = ["project_factory_impl_score.cpp"],
    hdrs = ["project_factory_impl.h"],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FFI"],
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__"],
    deps = [
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_enabler/details:score_calibration_enabler_impl",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/details:score_calibration_update_observer_impl",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory:interface",
    ],
)

# The SCORE project factory has no external dependencies to fake, so tests link the real one.
alias(
    name = "project_factory_impl_for_test",
    testonly = True,
    actual = ":project_factory_impl",
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__"],
)
