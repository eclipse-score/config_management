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

load("@score_sbom//:defs.bzl", "sbom")

# Product SBOM (SPDX 2.3 + CycloneDX 1.6) of the ConfigDaemon and the ConfigProvider libraries, built via //:sbom_product.
# score_sbom is a dev dependency, so this target is only available when Config Management is the root module.
#
# The SBOM describes the Linux x86_64 build: bazel build --config=host_gcc //:sbom_product
# The targets are the top-level product targets: the other public libraries are reached as their dependencies.
sbom(
    name = "sbom_product",
    component_license = "Apache-2.0",
    component_name = "score_config_management",
    module_lockfiles = ["//:MODULE.bazel.lock"],
    tags = ["manual"],
    targets = [
        "//score/config_management/config_daemon/code:config_daemon",
        "//score/config_management/config_provider:config_provider_builder_impl",
        "//score/config_management/config_provider:config_provider_factory_impl",
    ],
    visibility = ["//visibility:public"],
)
