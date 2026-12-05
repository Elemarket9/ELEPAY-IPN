FROM python:3.12-slim AS build
WORKDIR /build
COPY pyproject.toml ./
COPY ipn ./ipn
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 IPN_MODE=development
WORKDIR /app
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels elepay-ipn-development==0.1.0 \
    && rm -rf /wheels
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["elepay-ipn"]
CMD ["serve", "--host", "0.0.0.0"]
