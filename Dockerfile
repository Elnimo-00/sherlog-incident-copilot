FROM python:3.13-slim
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home sherlog && mkdir /data && chown sherlog /data
USER sherlog
WORKDIR /data
EXPOSE 8765
ENTRYPOINT ["sherlog"]
CMD ["serve", "--host", "0.0.0.0"]
