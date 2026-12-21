# Pinned by digest for reproducible builds.
FROM node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5
# ffmpeg and ffprobe transcode untrusted feedback video in sanitizer mode; sharp brings its own libvips.
RUN apk add --no-cache ffmpeg
WORKDIR /bridge
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY attachments.ts bearer.ts bridge.ts delivery-status.ts sanitizer.ts ./
# Run this entry point as a separate service with only publisher credentials.
COPY --from=intake publisher/*.ts ./publisher/
COPY --from=intake convex/lib/updates.ts ./convex/lib/
USER node
# Bridge mode. `node sanitizer.ts` selects sanitizer mode, which runs as its own secret-free container.
CMD ["node", "bridge.ts"]
