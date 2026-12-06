# Official manager image + project files.
# The image's own init (/etc/cont-init.d/0-wazuh-init) copies /wazuh-config-mount/* onto
# /var/ossec on every start, so files stay current even when volumes are populated.
ARG WAZUH_VERSION
FROM wazuh/wazuh-manager:${WAZUH_VERSION} AS base
COPY manager/ /wazuh-config-mount/
COPY config/wazuh_cluster/wazuh_manager.conf /wazuh-config-mount/etc/ossec.conf
COPY --chmod=755 docker/0z-project-perms /etc/cont-init.d/0z-project-perms

# Validation stage (not part of the final image): offense self-test + ossec.conf/rule/decoder syntax
FROM base AS check
RUN /wazuh-config-mount/integrations/custom-offense --selftest && \
    /wazuh-config-mount/integrations/kev-check --selftest && \
    /wazuh-config-mount/integrations/blocklist-update --selftest && \
    /wazuh-config-mount/integrations/anomaly-check --selftest && \
    /wazuh-config-mount/integrations/ueba-check --selftest && \
    /wazuh-config-mount/integrations/slow-correlation --selftest && \
    /wazuh-config-mount/integrations/siem-health --selftest && \
    /wazuh-config-mount/integrations/webshell-source --selftest && \
    T=/var/ossec/data_tmp && \
    cp -a $T/permanent/var/ossec/etc/. $T/exclusion/var/ossec/etc/. /var/ossec/etc/ && \
    cp -r /wazuh-config-mount/* /var/ossec/ && chown -R wazuh:wazuh /var/ossec/etc/lists && \
    /var/ossec/bin/wazuh-analysisd -t && touch /checked

FROM base
COPY --from=check /checked /checked
