ARG NODE_BASE_IMAGE
FROM ${NODE_BASE_IMAGE}
WORKDIR /relay
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY main.ts provider.ts relay.ts store.ts ./
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --start-period=20s --start-interval=2s --timeout=5s CMD ["node", "-e", "fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1))"]
CMD ["node","main.ts"]
