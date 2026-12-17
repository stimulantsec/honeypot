FROM python:3.15-slim
RUN pip install --no-cache-dir scikit-learn==1.10.0 && useradd -u 10001 hp && mkdir /data && chown hp /data
COPY analyzer.py /analyzer.py
USER 10001
CMD ["python3", "-u", "/analyzer.py"]
