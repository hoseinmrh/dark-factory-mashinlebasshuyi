FROM python:3.12-slim
WORKDIR /app
COPY app.py service.py state.py validation.py planner.py ./
ENV PYTHONDONTWRITEBYTECODE=1 PORT=8080 EXPOSURE_DB=/app/data/exposure.sqlite3
EXPOSE 8080
CMD ["python", "-u", "app.py"]
