..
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

Release Note
============

.. document:: Config Management Release Note
   :id: doc__config_management_release_note
   :status: valid
   :version: 1
   :safety: ASIL_B
   :security: YES
   :realizes: wp__module_sw_release_note[version==1]

For the release notes, see the
`Config Management releases <https://github.com/eclipse-score/config_management/releases>`_ on GitHub.

Software Bill of Materials
--------------------------

The Software Bill of Materials (SBOM) lists the external dependencies of the ConfigDaemon and the ConfigProvider libraries in the Linux x86_64 build.
CI generates it on every pull request and on ``main``.
When a release is published, CI attaches it to the
`release <https://github.com/eclipse-score/config_management/releases>`__
in SPDX 2.3 (``sbom_product.spdx.json``) and CycloneDX 1.6 (``sbom_product.cdx.json``).
To generate it locally, run ``bazel build --config=host_gcc //:sbom_product``.
