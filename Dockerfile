FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
WORKDIR /app
COPY package.json LICENSE ./
COPY src/ src/
COPY vendor/ vendor/
COPY scripts/ scripts/
RUN install -d -o node -g node -m 0700 /data /snapshots
ENV NODE_ENV=production AGENTX_DATA_DIR=/data AGENTX_HOST=0.0.0.0 AGENTX_PORT=47831
USER node
EXPOSE 47831
CMD ["node", "--disable-warning=ExperimentalWarning", "src/index.mjs", "serve"]
