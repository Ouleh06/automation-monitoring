FROM monitoring-server:v2
WORKDIR /app
COPY app.py security_module.py grafieken_module.py ./
COPY templates/ ./templates/
EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "app:app"]
