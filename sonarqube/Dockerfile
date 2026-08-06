# Pinned to the exact tested version, not the floating :community tag.
FROM sonarqube:26.7.0.124771-community

USER root
ADD --chown=sonarqube:sonarqube \
    https://github.com/cbomkit/sonar-cryptography/releases/download/1.6.1/sonar-cryptography-plugin-1.6.1.jar \
    /opt/sonarqube/extensions/plugins/sonar-cryptography-plugin-1.6.1.jar
USER sonarqube
