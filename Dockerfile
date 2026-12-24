FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tzdata && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./app/
ENV DATA=/data POST_PORT=8760
EXPOSE 8760
VOLUME /data
CMD ["python", "app/post_app.py"]
