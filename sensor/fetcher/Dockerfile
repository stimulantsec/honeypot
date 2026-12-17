FROM python:3.15-alpine
RUN adduser -D -u 10001 hp && mkdir /out && chown hp /out
COPY fetcher.py /fetcher.py
USER 10001
CMD ["python3", "-u", "/fetcher.py"]
