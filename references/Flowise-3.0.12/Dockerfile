# Build local monorepo image
# docker build --no-cache -t  flowise .

# Run image
# docker run -d -p 3000:3000 flowise

FROM node:20-alpine

# Install system dependencies and build tools
RUN apk update && \
    apk add --no-cache \
        libc6-compat \
        python3 \
        py3-setuptools \
        make \
        g++ \
        build-base \
        cairo-dev \
        pango-dev \
        chromium \
        curl && \
    npm install -g pnpm@9

ENV PUPPETEER_SKIP_DOWNLOAD=true
ENV PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium-browser

ENV NODE_OPTIONS=--max-old-space-size=8192
# node-gyp: use the headers bundled in the node image instead of downloading them
ENV npm_config_nodedir=/usr/local

WORKDIR /usr/src/flowise

# Copy app source
COPY . .

# Install dependencies and build
RUN pnpm install && \
    pnpm build --concurrency=1

# No 'chown -R' / USER node: re-owning node_modules duplicated several GB into a new layer
# and was very slow. The container runs as root (test lab only).

EXPOSE 3000 6655

# Run the Flowise server and the api-documentation module (OpenAPI at :6655/openapi.json)
CMD [ "sh", "-c", "(cd packages/api-documentation && node dist/index.js) & exec pnpm start" ]