import express from 'express';
import {
  scanUrl,
  getScanHistory,
  getScanById,
  getStats,
  reportUrl,
  getBrands
} from '../controllers/scanController.js';

const router = express.Router();

// Real-Time URL Scan API
router.post('/scan', scanUrl);

// Scan History & Detailed Record APIs
router.get('/scans', getScanHistory);
router.get('/scans/:id', getScanById);

// Platform Statistics & Insights API
router.get('/stats', getStats);

// Community Report Submission API
router.post('/report', reportUrl);

// Brand Targets List API
router.get('/brands', getBrands);

export default router;
