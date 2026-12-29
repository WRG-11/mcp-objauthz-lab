# Vulnerable by design. Publish its port on 127.0.0.1 only, as the README does.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e

WORKDIR /lab
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY src ./src
COPY poc ./poc
COPY challenge.js ./

# Inside the container only: a published port does not reach the container's own loopback.
ENV HOST=0.0.0.0
USER node

ENTRYPOINT ["node"]
CMD ["poc/exploit.js"]
