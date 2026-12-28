# swu-load image: strongSwan 6.0.x (charon + swanctl + vici) with the
# eap-aka-3gpp plugin (Milenage from K/OPc), plus the swu-agent supervisor.
# The same image is the UE (role ue) and the self-test responder (role responder).
FROM debian:12-slim AS build
ARG SS_VERSION=6.0.1
ARG SS_SHA256=
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential curl ca-certificates bzip2 patch pkg-config \
      libssl-dev libgmp-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL -o ss.tar.bz2 https://download.strongswan.org/strongswan-${SS_VERSION}.tar.bz2 \
 && if [ -n "$SS_SHA256" ]; then echo "$SS_SHA256  ss.tar.bz2" | sha256sum -c -; fi \
 && tar xjf ss.tar.bz2 && mv strongswan-${SS_VERSION} ss
COPY image/strongswan-swu.patch /src/
RUN cd ss && patch -p1 < ../strongswan-swu.patch
RUN cd ss && ./configure --prefix=/opt/ss --sysconfdir=/etc \
      --enable-swanctl --enable-vici --enable-eap-aka --enable-eap-aka-3gpp \
      --enable-eap-identity --enable-p-cscf --enable-openssl --enable-fips-prf \
      --enable-attr --disable-stroke --disable-scepclient --disable-pki \
      --disable-man-pages --disable-systemd --disable-updown \
 && make -j"$(nproc)" && make install
RUN cp -r ss/src/libcharon/plugins/vici/python/vici /opt/ss/vici \
 && ls /opt/ss/lib/ipsec/plugins | tr '\n' ' '

FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      libssl3 libgmp10 python3 python3-dnspython iproute2 iputils-ping \
      iptables ca-certificates procps && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/ss /opt/ss
RUN mv /opt/ss/vici /usr/lib/python3/dist-packages/vici \
 && echo /opt/ss/lib > /etc/ld.so.conf.d/ss.conf && ldconfig
ENV PATH=/opt/ss/sbin:/opt/ss/libexec/ipsec:$PATH
COPY agent/swu_agent.py /usr/local/bin/swu-agent
RUN chmod 755 /usr/local/bin/swu-agent
ENTRYPOINT ["python3", "/usr/local/bin/swu-agent"]
