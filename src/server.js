import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import { initDatabase } from './db/database.js';
import apiRoutes from './routes/apiRoutes.js';
dotenv.config();
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 5000;
// Initialize SQLite database
initDatabase();
// Security Middlewares
app.use(helmet({
contentSecurityPolicy: false // Disabled CSP for inline styles in frontend demo dashboard
}));
app.use(cors({
origin: process.env.ALLOWED_ORIGINS || '*'
}));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
// Serve static frontend files
app.use(express.static(path.join(__dirname, '../public')));
// Health Check Endpoint
app.get('/api/health', (req, res) => {
res.status(200).json({
status: 'UP',
system: 'Phishing Detection Engine & Database',
timestamp: new Date().toISOString(),
engineStatus: 'ACTIVE',
database: 'SQLite (WAL Mode)'
});
});
// API Routes
app.use('/api', apiRoutes);
// Catch-all route for frontend dashboard Single Page Application
app.get('\*', (req, res) => {
if (req.path.startsWith('/api')) {
return res.status(404).json({ error: `API route ${req.path} not found.` });
}
res.sendFile(path.join(__dirname, '../public/index.html'));
});
// Error handling middleware
app.use((err, req, res, next) => {
console.error('[Server Error]', err);
res.status(500).json({ error: 'Internal Server Error', message: err.message });
});
app.listen(PORT, () => {
console.log(`=======================================================`);
console.log(`🛡️ Phishing Detection Backend & Database API Server`);
console.log(`🚀 Running at: http://localhost:${PORT}`);
console.log(`📊 Health Endpoint: http://localhost:${PORT}/api/health`);
console.log(`=======================================================`);
});

