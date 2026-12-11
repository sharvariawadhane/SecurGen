$env:NGROK_AUTHTOKEN = "<your-ngrok-token>"
cd backend
.\mvnw.cmd spring-boot:run

cd frontend
npm run dev