# Throwaway environment for running UNKNOWN or MALICIOUS package samples.
# Contains Python and the guard only: no secrets, no credentials, no project files
# beyond the guard and the harness. Run it only through benchmarks/run_isolated.sh,
# which adds --network none, a read-only root and dropped capabilities.
FROM python:3.12-slim

RUN useradd --create-home --uid 10001 bench
COPY supply_chain_guard /guard/supply_chain_guard
COPY benchmarks/run_sample.py /guard/benchmarks/run_sample.py
WORKDIR /guard
USER bench
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/home/bench
ENTRYPOINT ["python", "/guard/benchmarks/run_sample.py"]
