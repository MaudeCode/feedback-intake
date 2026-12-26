ARG NODE_BASE_IMAGE
FROM ${NODE_BASE_IMAGE}
# ffmpeg and ffprobe transcode untrusted feedback video in sanitizer mode; sharp brings its own libvips.
RUN apk add --no-cache ffmpeg
WORKDIR /bridge
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY *.ts ./
# Run this entry point as a separate service with only publisher credentials.
COPY --from=intake publisher/*.ts ./publisher/
USER node
# Bridge mode. `node sanitizer.ts` selects sanitizer mode, which runs as its own secret-free container.
CMD ["node", "bridge.ts"]
