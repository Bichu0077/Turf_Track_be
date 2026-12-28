import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import { isProduction, PORT } from './src/config/constants.js';

// Import routes
import authRoutes from './src/routes/authRoutes.js';
import turfRoutes from './src/routes/turfRoutes.js';
import bookingRoutes from './src/routes/bookingRoutes.js';
import paymentRoutes from './src/routes/paymentRoutes.js';
import superadminRoutes from './src/routes/superadminRoutes.js';
import exportRoutes from './src/routes/exportRoutes.js';
import settlementRoutes from './src/routes/settlementRoutes.js';

const app = express();
const isTest = process.env.NODE_ENV === 'test';
const WEBHOOK_PATH = '/api/payments/webhook';

// The API runs behind one proxy, which adds the visitor's address
app.set('trust proxy', 1);

// Middleware
const allowedOrigins = (process.env.CORS_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean);
app.use(helmet());
app.use(cors({ origin: allowedOrigins.length ? allowedOrigins : '*' }));
app.use(express.json({
  limit: '10mb',
  verify: (req, res, buffer) => {
    // Webhook signatures cover the exact bytes that were sent
    if (req.originalUrl.startsWith(WEBHOOK_PATH)) req.rawBody = buffer;
  },
}));
if (!isTest) app.use(morgan(isProduction ? 'combined' : 'dev'));

// Health check
app.get('/', (req, res) => res.json({ ok: true, message: 'TurfTrack API Server' }));

// API Routes
app.use('/api/auth', authRoutes);
app.use('/api/turfs', turfRoutes);
app.use('/api/bookings', bookingRoutes);
app.use('/api/payments', paymentRoutes);
app.use('/api/superadmin/export', exportRoutes);
app.use('/api/superadmin', settlementRoutes);
app.use('/api/superadmin', superadminRoutes);

// 404 handler
app.use((req, res) => {
  res.status(404).json({ message: 'Route not found' });
});

// Error handling middleware
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  // Bad requests, such as invalid JSON or a body that is too large
  if (err.status >= 400 && err.status < 500 && err.expose) {
    return res.status(err.status).json({ message: err.status === 413 ? 'Request is too large' : 'Invalid request' });
  }
  console.error(`${req.method} ${req.path} failed:`, err);
  res.status(500).json({ message: 'Server error' });
});

if (!isTest) {
  app.listen(PORT, () => console.log(`TurfTrack API listening on http://localhost:${PORT}`));
}

export default app;
