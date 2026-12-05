# Resmi manager imajı + proje dosyaları.
# İmajın kendi init'i (/etc/cont-init.d/0-wazuh-init) /wazuh-config-mount/* içeriğini
# her açılışta /var/ossec üzerine kopyalar; volume'lar dolu olsa bile güncel kalır.
ARG WAZUH_VERSION
FROM wazuh/wazuh-manager:${WAZUH_VERSION} AS base
COPY manager/ /wazuh-config-mount/
COPY config/wazuh_cluster/wazuh_manager.conf /wazuh-config-mount/etc/ossec.conf
COPY --chmod=755 docker/0z-project-perms /etc/cont-init.d/0z-project-perms

# Doğrulama aşaması (son imaja girmez): offense self-test + ossec.conf/kural/decoder sözdizimi
FROM base AS check
RUN /wazuh-config-mount/integrations/custom-offense --selftest && \
    T=/var/ossec/data_tmp && \
    cp -a $T/permanent/var/ossec/etc/. $T/exclusion/var/ossec/etc/. /var/ossec/etc/ && \
    cp -r /wazuh-config-mount/* /var/ossec/ && chown -R wazuh:wazuh /var/ossec/etc/lists && \
    /var/ossec/bin/wazuh-analysisd -t && touch /checked

FROM base
COPY --from=check /checked /checked
