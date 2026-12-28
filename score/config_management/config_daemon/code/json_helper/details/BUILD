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
    name = "details",
    testonly = False,
    srcs = ["json_helper_impl.cpp"],
    hdrs = ["json_helper_impl.h"],
    features = COMPILER_WARNING_FEATURES,
    tags = ["FFI"],
    visibility = [
        "//score:__subpackages__",
        "//score/config_management/config_daemon/code:__subpackages__",
        "@@//:__subpackages__",
    ],
    deps = [
        "//score/config_management/config_daemon/code/json_helper",
        "@score_baselibs//score/filesystem",
        "@score_baselibs//score/json",
    ],
)
