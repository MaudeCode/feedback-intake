ARG NODE_BASE_IMAGE
FROM ${NODE_BASE_IMAGE}
WORKDIR /gateway
RUN mkdir /data && chown node:node /data
COPY main.ts peer.ts queue.ts live.ts changelog.ts ./
USER node
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --start-period=20s --start-interval=2s --timeout=5s CMD ["node", "-e", "fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1))"]
CMD ["node","main.ts"]
