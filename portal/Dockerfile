# Portal de licencias de DexShield
FROM node:20-slim

# better-sqlite3 trae binarios prebuilt para node:20-slim; sin toolchain extra.
WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev

COPY server.js ./
COPY public ./public

ENV PORT=8080
ENV DB_PATH=/data/dexshield.db
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://localhost:8080/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
