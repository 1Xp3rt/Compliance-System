const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const app = express();
require('dotenv').config();

// MongoDB connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/compliance-db');

// Data Access Schema
const DataAccessSchema = new mongoose.Schema({
  userId: String,
  userEmail: String,
  dataType: String,
  accessReason: String,
  accessedAt: { type: Date, default: Date.now },
  accessMethod: String,
  complianceRule: String,
  riskLevel: { type: String, enum: ['low', 'medium', 'high'] },
  predictedViolation: { type: Boolean, default: false },
  violationScore: Number,
  violations: [String],
  consentStatus: Object,
  automatedAction: String,
  blocked: { type: Boolean, default: false },
  blockReason: String
});

// Consent Schema
const ConsentSchema = new mongoose.Schema({
  userId: String,
  userEmail: String,
  consentType: String,
  consentGiven: Boolean,
  givenAt: { type: Date, default: Date.now },
  expiresAt: Date,
  purpose: String,
  dataCategories: [String],
  gdprArticle: String,
  version: String,
  ipAddress: String,
  userAgent: String
});

const DataAccess = mongoose.model('DataAccess', DataAccessSchema);
const Consent = mongoose.model('Consent', ConsentSchema);

app.use(cors());
app.use(express.json());

// Function to check consent for data access
async function checkConsentForAccess(accessData) {
  try {
    // Find active consent for this user
    const activeConsent = await Consent.findOne({
      userEmail: accessData.userEmail,
      consentGiven: true,
      expiresAt: { $gt: new Date() },
      dataCategories: { $in: [accessData.dataType] }
    });

    if (!activeConsent) {
      return {
        hasConsent: false,
        consent: null,
        violationReason: 'NO_ACTIVE_CONSENT',
        message: `No valid consent found for ${accessData.dataType} data`
      };
    }

    // Check if consent covers this access reason/purpose
    const purposeMatch = activeConsent.purpose && 
      accessData.accessReason &&
      activeConsent.purpose.toLowerCase().includes(accessData.accessReason.toLowerCase());
    
    return {
      hasConsent: true,
      consent: activeConsent,
      consentValid: true,
      purposeMatch: purposeMatch,
      expiresAt: activeConsent.expiresAt,
      purpose: activeConsent.purpose
    };
  } catch (error) {
    console.error('Consent check error:', error);
    return {
      hasConsent: false,
      violationReason: 'CHECK_ERROR',
      message: 'Error checking consent records'
    };
  }
}

// Realistic violation prediction with consent checking
async function predictViolationRealistic(accessData) {
  let violationScore = 0;
  const violations = [];
  
  // 1. First check consent - this is CRITICAL for GDPR
  const consentCheck = await checkConsentForAccess(accessData);
  
  if (!consentCheck.hasConsent) {
    violations.push(`Missing consent for ${accessData.dataType} data`);
    violationScore += 70; // High score for missing consent
  } else if (consentCheck.purposeMatch === false) {
    violations.push('Access reason does not match consent purpose');
    violationScore += 40;
  }

  // 2. Get user history for context
  try {
    const userHistory = await DataAccess.aggregate([
      { $match: { userEmail: accessData.userEmail } },
      { 
        $group: {
          _id: null,
          totalAccess: { $sum: 1 },
          lastAccess: { $max: '$accessedAt' }
        }
      }
    ]);
    
    // If user has history, check for unusual patterns
    if (userHistory.length > 0 && userHistory[0].totalAccess > 10) {
      const hoursSinceLastAccess = (new Date() - new Date(userHistory[0].lastAccess)) / (1000 * 60 * 60);
      if (hoursSinceLastAccess < 1) {
        violations.push('Frequent access pattern detected');
        violationScore += 15;
      }
    }
  } catch (error) {
    console.log('No user history found or error:', error.message);
  }

  // 3. Time-based patterns (unusual hours)
  const hour = new Date().getHours();
  const dayOfWeek = new Date().getDay();
  const isWeekend = [0, 6].includes(dayOfWeek);
  
  if (hour < 6 || hour > 22) {
    violations.push(`After-hours access (${hour}:00)`);
    violationScore += 15;
  }
  
  if (isWeekend) {
    violations.push('Weekend access');
    violationScore += 20;
  }

  // 4. Data sensitivity weighting
  const sensitivityWeights = {
    'public': 0,
    'profile': 10,
    'contact': 15,
    'payment': 50,
    'health': 70,
    'sensitive': 60,
    'financial': 65
  };
  
  const sensitivityScore = sensitivityWeights[accessData.dataType] || 20;
  violationScore += sensitivityScore;
  
  if (sensitivityScore > 30) {
    violations.push(`High sensitivity data: ${accessData.dataType}`);
  }

  // 5. Missing or insufficient access reason
  if (!accessData.accessReason || accessData.accessReason.trim().length < 10) {
    violations.push('Insufficient access reason');
    violationScore += 25;
  }

  // 6. High risk without proper justification
  if (accessData.riskLevel === 'high' && (!accessData.accessReason || accessData.accessReason.length < 20)) {
    violations.push('High risk level requires detailed justification');
    violationScore += 35;
  }

  // 7. Automated access to sensitive data
  if (accessData.accessMethod === 'automated' && sensitivityScore > 30) {
    violations.push('Automated access to sensitive data');
    violationScore += 30;
  }

  return {
    predictedViolation: violationScore > 50,
    violationScore: Math.min(violationScore, 100),
    violations: violations,
    consentStatus: consentCheck,
    recommendedAction: violationScore > 70 ? 'BLOCK_AND_ALERT' : 
                      violationScore > 50 ? 'ALERT_REVIEW' : 'ALLOW'
  };
}

// Record consent
app.post('/api/consent', async (req, res) => {
  try {
    const consent = new Consent(req.body);
    await consent.save();
    
    // Simple risk assessment for consent
    const riskFactors = {
      shortExpiry: consent.expiresAt ? 
        (new Date(consent.expiresAt) - new Date()) < 2592000000 ? 30 : 0 : 20,
      broadCategories: consent.dataCategories?.length > 5 ? 25 : 0,
      vaguePurpose: !consent.purpose || consent.purpose.length < 20 ? 20 : 0
    };
    
    const riskScore = Object.values(riskFactors).reduce((a, b) => a + b, 0);
    
    res.json({ 
      success: true, 
      consent,
      riskScore,
      automatedAction: riskScore > 70 ? 'flag-for-review' : 'auto-approved'
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Record data access with AI prediction
app.post('/api/data-access', async (req, res) => {
  try {
    const access = new DataAccess(req.body);
    
    // Get prediction with consent checking
    const prediction = await predictViolationRealistic(req.body);
    
    // Store prediction results
    access.predictedViolation = prediction.predictedViolation;
    access.violationScore = prediction.violationScore;
    access.violations = prediction.violations;
    access.consentStatus = prediction.consentStatus;
    access.automatedAction = prediction.recommendedAction;
    
    // Take automatic action based on severity
    if (prediction.recommendedAction === 'BLOCK_AND_ALERT') {
      access.blocked = true;
      access.blockReason = 'High risk violation predicted - missing or invalid consent';
      console.log(`🚨 BLOCKED: High-risk access attempt by ${req.body.userEmail} for ${req.body.dataType} data`);
    } else if (prediction.recommendedAction === 'ALERT_REVIEW') {
      access.blockReason = 'Needs manual review';
      console.log(`⚠️  REVIEW NEEDED: Suspicious access by ${req.body.userEmail}`);
    }
    
    await access.save();
    
    res.json({ 
      success: true, 
      access,
      prediction: {
        violationScore: prediction.violationScore,
        violations: prediction.violations,
        recommendedAction: prediction.recommendedAction,
        consentStatus: prediction.consentStatus
      }
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Dashboard data
app.get('/api/dashboard', async (req, res) => {
  try {
    const [consents, accesses] = await Promise.all([
      Consent.find().sort({ givenAt: -1 }).limit(100),
      DataAccess.find().sort({ accessedAt: -1 }).limit(100)
    ]);
    
    // Calculate consent compliance stats
    const totalAccesses = await DataAccess.countDocuments();
    const accessesWithConsent = await DataAccess.countDocuments({
      'consentStatus.hasConsent': true
    });
    
    const blockedAccesses = await DataAccess.countDocuments({
      blocked: true
    });
    
    const stats = {
      totalConsents: await Consent.countDocuments(),
      activeConsents: await Consent.countDocuments({ 
        expiresAt: { $gt: new Date() },
        consentGiven: true 
      }),
      totalAccesses: totalAccesses,
      accessesWithConsent: accessesWithConsent,
      consentComplianceRate: totalAccesses > 0 ? 
        Math.round((accessesWithConsent / totalAccesses) * 100) : 100,
      predictedViolations: await DataAccess.countDocuments({ 
        predictedViolation: true 
      }),
      blockedAccesses: blockedAccesses,
      complianceScore: await calculateComplianceScore(),
      highRiskAccesses: await DataAccess.countDocuments({ 
        riskLevel: 'high' 
      })
    };
    
    res.json({ stats, consents, accesses });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Check consent for specific user and data type
app.get('/api/check-consent/:email/:dataType', async (req, res) => {
  try {
    const { email, dataType } = req.params;
    const consent = await Consent.findOne({
      userEmail: email,
      consentGiven: true,
      expiresAt: { $gt: new Date() },
      dataCategories: { $in: [dataType] }
    }).sort({ expiresAt: -1 });
    
    res.json({
      hasConsent: !!consent,
      consent: consent,
      message: consent ? 
        `Valid consent until ${new Date(consent.expiresAt).toLocaleDateString()}` :
        `No valid consent for ${dataType} data`
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Compliance rules tracking
app.get('/api/compliance-rules', (req, res) => {
  const rules = [
    {
      id: 'GDPR-6',
      name: 'Lawfulness of Processing',
      description: 'Processing must have legal basis (consent, contract, etc.)',
      status: 'automated',
      lastChecked: new Date(),
      automatedChecks: true
    },
    {
      id: 'GDPR-7',
      name: 'Conditions for Consent',
      description: 'Consent must be freely given, specific, informed, and unambiguous',
      status: 'monitoring',
      lastChecked: new Date(),
      automatedChecks: true
    },
    {
      id: 'GDPR-17',
      name: 'Right to Erasure',
      description: 'Data subject\'s right to request deletion of their data',
      status: 'manual',
      lastChecked: new Date(),
      automatedChecks: false
    },
    {
      id: 'GDPR-5',
      name: 'Purpose Limitation',
      description: 'Data collected for specified, explicit, and legitimate purposes',
      status: 'automated',
      lastChecked: new Date(),
      automatedChecks: true
    }
  ];
  res.json(rules);
});

// Get user's access history
app.get('/api/user-history/:email', async (req, res) => {
  try {
    const history = await DataAccess.find({ 
      userEmail: req.params.email 
    }).sort({ accessedAt: -1 }).limit(20);
    
    res.json({ history });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Calculate overall compliance score
async function calculateComplianceScore() {
  const totalAccesses = await DataAccess.countDocuments();
  if (totalAccesses === 0) return 100;
  
  const compliantAccesses = await DataAccess.countDocuments({
    predictedViolation: false,
    blocked: false
  });
  
  const consentCompliance = await DataAccess.countDocuments({
    'consentStatus.hasConsent': true
  });
  
  // Weighted score: 70% based on no violations, 30% based on consent compliance
  const violationScore = (compliantAccesses / totalAccesses) * 70;
  const consentScore = (consentCompliance / totalAccesses) * 30;
  
  return Math.round(violationScore + consentScore);
}

// Simple violation prediction (backup)
function predictViolation(accessData) {
  const violations = [
    accessData.riskLevel === 'high' && !accessData.accessReason,
    accessData.dataType === 'sensitive' && accessData.accessMethod === 'automated',
    new Date().getHours() < 6 || new Date().getHours() > 22
  ];
  
  return violations.some(v => v);
}

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`🚀 Proactive Compliance System running on port ${PORT}`);
  console.log(`📊 Dashboard: http://localhost:${PORT}/api/dashboard`);
  console.log(`🔐 Consent API: POST http://localhost:${PORT}/api/consent`);
  console.log(`📝 Access API: POST http://localhost:${PORT}/api/data-access`);
});