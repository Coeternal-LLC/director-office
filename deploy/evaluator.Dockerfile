# Optional, separately reviewed image for signed operations. Build against a
# digest-pinned Office. The context is the output of tools/linux-l4.sh.
ARG OFFICE_IMAGE
FROM --platform=linux/amd64 rust:1.100.1-bookworm@sha256:0a933300da219c824fb1c34a4ffef9a6579eaab7ddbf175c3f8db68ddab345c6 AS runtime
COPY l4 /usr/bin/l4
COPY L4-LICENSE /opt/evaluator/usr/share/doc/l4/LICENSE
RUN --network=none set -eu; \
    echo 'e4e2c82bfe3717b01feac26e32e7a9303489c94e6aa63b95141fe66948e28ecb  /usr/bin/l4' | sha256sum -c -; \
    cp -L --parents /usr/bin/l4 /lib64/ld-linux-x86-64.so.2 \
      /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 \
      /lib/x86_64-linux-gnu/libz.so.1 /usr/lib/x86_64-linux-gnu/libgmp.so.10 /opt/evaluator; \
    cp -L --parents /usr/share/doc/libc6/copyright /usr/share/doc/zlib1g/copyright /usr/share/doc/libgmp10/copyright /opt/evaluator; \
    chroot /opt/evaluator /usr/bin/l4 --version
FROM ${OFFICE_IMAGE}
COPY --from=runtime /opt/evaluator/ /
