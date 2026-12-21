FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends socat \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /challenge

COPY KTV_patched ld-2.43.so libc.so.6 run.sh flag ./
RUN sed -i 's/\r$//' /challenge/run.sh \
    && chmod 0555 /challenge/KTV_patched /challenge/ld-2.43.so /challenge/libc.so.6 \
    && chmod 0555 /challenge/run.sh \
    && chmod 0555 /challenge/flag

EXPOSE 1337

CMD ["socat", "TCP-LISTEN:9009,reuseaddr,fork", "EXEC:/challenge/run.sh,stderr"]

# sudo docker build . -t ktv && sudo docker run -d --rm -p 9009:9009 -it ktv