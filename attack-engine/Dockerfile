# Use Python 3.12 slim for ARM64 (M1 Mac)
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Install basic system tools
RUN apt-get update && apt-get install -y \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install Python libraries
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --- THE INDUSTRIAL WAY TO INSTALL PLAYWRIGHT ---
# This command automatically finds the correct libraries for your OS
RUN playwright install chromium
RUN playwright install-deps chromium

# Copy the rest of your code
COPY . .

# Environment variables (Defaults)
ENV REDIS_HOST=redis
ENV DB_HOST=postgres
ENV DB_USER=james
ENV DB_PASS=password123

# Start the agent
CMD ["python", "agent_main.py"]