# A scan target for scripts/live-host.sh: sshd, root login by key, the tools a scan needs.
FROM debian:13-slim
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends openssh-server procps util-linux iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd /root/.ssh && chmod 700 /root/.ssh \
 && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
COPY authorized_keys /root/.ssh/authorized_keys
RUN chmod 600 /root/.ssh/authorized_keys
CMD ["/usr/sbin/sshd", "-D", "-e"]
