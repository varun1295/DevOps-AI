FROM python:3.14
WORKDIR /k8s-practice/src
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8080
RUN useradd dockeragent
USER dockeragent
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
