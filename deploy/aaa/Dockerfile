# vectorcore-aaa, the ePDG's 3GPP AAA (SWm from the ePDG, SWx to the HSS, S6b from the PGW), built from the source
# vendored in upstream/ at the commit upstream/UPSTREAM names, plus patches/*.patch. Build context: deploy/aaa (install.sh builds it).
FROM erlang:27 AS build
COPY upstream /src
# Local changes to the vendored source: patches/*.patch, applied in name order;
# the build fails if one does not apply.
COPY patches /patches
WORKDIR /src
RUN set -e; for p in /patches/*.patch; do echo "applying $p"; patch -p1 < "$p"; done
RUN rebar3 compile && rebar3 escriptize
FROM erlang:27
COPY --from=build /src/_build/default/bin/vectorcore-aaa /opt/aaa/vectorcore-aaa
WORKDIR /opt/aaa
ENTRYPOINT ["sh", "-c", "mkdir -p log && ERL_FLAGS='-config /etc/aaa/aaa.config' exec /opt/aaa/vectorcore-aaa"]
