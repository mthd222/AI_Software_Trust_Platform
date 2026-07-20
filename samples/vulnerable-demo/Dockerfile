# Demo Dockerfile for Preflight — intentionally misconfigured.
FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
ENV STRIPE_SECRET_KEY=sk_live_TEST_PLACEHOLDER_VALUE
ADD https://internal.acme.io/tools/setup.sh /setup.sh
EXPOSE 3000
CMD ["node", "server.js"]
