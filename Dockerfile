FROM node:26.15.1-bookworm-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run check && npm run format:check && npm prune --omit=dev
FROM build AS test
RUN npm ci
CMD ["npm", "run", "test:integration"]
FROM node:26.15.1-bookworm-slim
ENV NODE_ENV=production MODE=production
WORKDIR /app
COPY --from=build --chown=node:node /app/package*.json ./
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/dist ./dist
COPY --from=build --chown=node:node /app/migrations ./migrations
COPY --from=build --chown=node:node /app/console/dist ./console/dist
RUN mkdir -p /data/switchyard && chown node:node /data/switchyard
USER node
EXPOSE 3000
CMD ["node", "dist/main.js"]
