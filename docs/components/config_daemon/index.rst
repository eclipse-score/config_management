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

ConfigDaemon
############

.. document:: ConfigDaemon
   :id: doc__config_management_config_daemon
   :status: draft
   :version: 1
   :safety: ASIL_B
   :security: YES
   :realizes: wp__component_arch[version==1]
   :belongs_to: feat__config_mgmt

``ConfigDaemon`` centralizes the storage, verification and update of configuration parameters on
the target. It keeps all parameter sets of an ECU in one on-target database to which clients have
read-only access through the generic ``InternalConfigProvider`` IPC interface. Updates to the
database are performed exclusively through extensible plugins.

Further information:

- `Detailed design <https://github.com/eclipse-score/config_management/blob/main/score/config_management/config_daemon/detailed_design/README.md>`_
- `Component requirements <https://github.com/eclipse-score/config_management/tree/main/requirements/component_requirements/config_daemon>`_
