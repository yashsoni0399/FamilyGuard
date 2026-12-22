import 'dotenv/config';

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import mongoose from 'mongoose';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { randomBytes, createHash } from 'node:crypto';
import dns from 'node:dns';

// Optional DNS resolver configuration for MongoDB SRV lookups.
// If public DNS is blocked on your network, use the network's working DNS instead.
dns.setServers(['8.8.8.8', '1.1.1.1']);

const app = express();

// ========================================
// ENVIRONMENT CONFIGURATION
// ========================================

const PORT = Number(process.env.PORT || 5000);
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const NODE_ENV = process.env.NODE_ENV || 'development';

if (!MONGODB_URI) {
    console.error('Missing MONGODB_URI environment variable');
    process.exit(1);
}

if (!JWT_SECRET || JWT_SECRET.length < 32) {
    console.error('JWT_SECRET must contain at least 32 characters');
    process.exit(1);
}

// ========================================
// CORS CONFIGURATION
// ========================================

const allowedOrigins = (process.env.CORS_ORIGIN || '')
    .split(',')
    .map(origin => origin.trim())
    .filter(Boolean);

const corsOptions = {
    origin(origin, callback) {
        // Native apps and server-to-server clients may not send Origin.
        if (!origin) {
            return callback(null, true);
        }

        if (allowedOrigins.length === 0) {
            // Development fallback only.
            if (NODE_ENV !== 'production') {
                return callback(null, true);
            }

            return callback(new Error('CORS origin not configured'));
        }

        if (allowedOrigins.includes(origin)) {
            return callback(null, true);
        }

        return callback(new Error('Origin not allowed by CORS'));
    },
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
        'Content-Type',
        'Authorization',
        'X-Device-Token'
    ],
    credentials: false
};

app.use(cors(corsOptions));
app.use(helmet());
app.use(express.json({ limit: '32kb' }));

// ========================================
// RATE LIMITING
// ========================================

app.use(rateLimit({
    windowMs: 60 * 1000,
    limit: 120,
    standardHeaders: true,
    legacyHeaders: false
}));

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        error: 'Too many authentication attempts. Try again later.'
    }
});

// ========================================
// DATABASE MODELS
// ========================================

const parentSchema = new mongoose.Schema({
    email: {
        type: String,
        unique: true,
        lowercase: true,
        trim: true,
        required: true
    },
    passwordHash: {
        type: String,
        required: true
    },
    name: {
        type: String,
        required: true,
        maxlength: 80
    }
}, { timestamps: true });

const pairingSchema = new mongoose.Schema({
    codeHash: {
        type: String,
        unique: true,
        required: true
    },
    parentId: {
        type: mongoose.Schema.Types.ObjectId,
        required: true,
        ref: 'Parent'
    },
    expiresAt: {
        type: Date,
        required: true
    },
    claimedAt: Date,
    deviceName: String
}, { timestamps: true });

pairingSchema.index(
    { expiresAt: 1 },
    { expireAfterSeconds: 0 }
);

const deviceSchema = new mongoose.Schema({
    deviceId: {
        type: String,
        unique: true,
        required: true
    },
    deviceName: String,
    parentId: {
        type: mongoose.Schema.Types.ObjectId,
        required: true,
        ref: 'Parent'
    },
    tokenHash: {
        type: String,
        required: true
    },
    lastSeen: Date,
    battery: Number,
    location: {
        lat: Number,
        lng: Number,
        accuracy: Number,
        at: Date
    },
    consent: {
        location: Boolean,
        usage: Boolean
    }
}, { timestamps: true });

const locationSchema = new mongoose.Schema({
    deviceId: String,
    parentId: mongoose.Schema.Types.ObjectId,
    lat: Number,
    lng: Number,
    accuracy: Number,
    recordedAt: Date
}, { timestamps: true });

locationSchema.index({
    deviceId: 1,
    recordedAt: -1
});

const remoteSessionSchema = new mongoose.Schema({
    sessionId: { type: String, unique: true, required: true },
    deviceId: { type: String, required: true, index: true },
    parentId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
    mode: { type: String, enum: ['camera', 'microphone', 'screen'], required: true },
    status: { type: String, enum: ['pending', 'approved', 'denied', 'ended', 'expired'], default: 'pending', index: true },
    createdAt: { type: Date, default: Date.now },
    expiresAt: { type: Date, required: true },
    approvedAt: Date,
    endedAt: Date,
    offer: mongoose.Schema.Types.Mixed,
    answer: mongoose.Schema.Types.Mixed,
    parentCandidates: { type: [mongoose.Schema.Types.Mixed], default: [] },
    childCandidates: { type: [mongoose.Schema.Types.Mixed], default: [] }
}, { timestamps: true });
remoteSessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const usageSchema = new mongoose.Schema({
    deviceId: String,
    parentId: mongoose.Schema.Types.ObjectId,
    packageName: String,
    appName: String,
    minutes: Number,
    recordedAt: Date
}, { timestamps: true });

const Parent = mongoose.model('Parent', parentSchema);
const Pair = mongoose.model('Pairing', pairingSchema);
const Device = mongoose.model('Device', deviceSchema);
const Location = mongoose.model('Location', locationSchema);
const Usage = mongoose.model('Usage', usageSchema);
const RemoteSession = mongoose.model('RemoteSession', remoteSessionSchema);

// ========================================
// HELPERS
// ========================================

const hash = value =>
    createHash('sha256')
        .update(String(value))
        .digest('hex');

const signToken = parent =>
    jwt.sign(
        { sub: String(parent._id) },
        JWT_SECRET,
        { expiresIn: '30d' }
    );

// ========================================
// AUTHENTICATION MIDDLEWARE
// ========================================

function parentAuth(req, res, next) {
    try {
        const authorization = req.headers.authorization || '';

        if (!authorization.startsWith('Bearer ')) {
            return res.status(401).json({
                error: 'Parent login required'
            });
        }

        const token = authorization.slice(7);
        const decoded = jwt.verify(token, JWT_SECRET);

        req.parentId = decoded.sub;

        next();
    } catch {
        return res.status(401).json({
            error: 'Invalid or expired parent token'
        });
    }
}

async function childAuth(req, res, next) {
    try {
        const token = String(
            req.header('x-device-token') || ''
        );

        if (!token) {
            return res.status(401).json({
                error: 'Device token required'
            });
        }

        const device = await Device.findOne({
            tokenHash: hash(token)
        });

        if (!device) {
            return res.status(401).json({
                error: 'Invalid device token'
            });
        }

        req.device = device;
        next();
    } catch (error) {
        next(error);
    }
}

// ========================================
// HEALTH CHECK
// ========================================

app.get('/health', (req, res) => {
    res.json({
        ok: true,
        service: 'familyguard-api',
        environment: NODE_ENV,
        database:
            mongoose.connection.readyState === 1
                ? 'connected'
                : 'disconnected'
    });
});

// ========================================
// PARENT REGISTER
// ========================================

app.post(
    '/api/parent/register',
    authLimiter,
    async (req, res, next) => {
        try {
            const { name, email, password } = req.body || {};

            if (
                !name ||
                !/^\S+@\S+\.\S+$/.test(String(email || '')) ||
                String(password || '').length < 10
            ) {
                return res.status(400).json({
                    error: 'Name, valid email and password of at least 10 characters are required'
                });
            }

            const normalizedEmail = String(email).toLowerCase();

            if (await Parent.exists({ email: normalizedEmail })) {
                return res.status(409).json({
                    error: 'Email already registered'
                });
            }

            const parent = await Parent.create({
                name: String(name).trim().slice(0, 80),
                email: normalizedEmail,
                passwordHash: await bcrypt.hash(password, 12)
            });

            res.status(201).json({
                token: signToken(parent),
                parent: {
                    name: parent.name,
                    email: parent.email
                }
            });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// PARENT LOGIN
// ========================================

app.post(
    '/api/parent/login',
    authLimiter,
    async (req, res, next) => {
        try {
            const email = String(
                req.body?.email || ''
            ).toLowerCase();

            const password = String(
                req.body?.password || ''
            );

            const parent = await Parent.findOne({ email });

            if (
                !parent ||
                !await bcrypt.compare(
                    password,
                    parent.passwordHash
                )
            ) {
                return res.status(401).json({
                    error: 'Invalid email or password'
                });
            }

            res.json({
                token: signToken(parent),
                parent: {
                    name: parent.name,
                    email: parent.email
                }
            });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// CREATE CHILD PAIRING CODE
// ========================================

app.post(
    '/api/pairing/create',
    parentAuth,
    async (req, res, next) => {
        try {
            const code = randomBytes(4)
                .toString('hex')
                .slice(0, 6)
                .toUpperCase();

            await Pair.create({
                codeHash: hash(code),
                parentId: req.parentId,
                expiresAt: new Date(
                    Date.now() + 10 * 60 * 1000
                )
            });

            res.status(201).json({
                code,
                expiresInSeconds: 600
            });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// CLAIM PAIRING CODE
// ========================================

app.post(
    '/api/pairing/claim',
    async (req, res, next) => {
        try {
            const code = String(
                req.body?.code || ''
            ).toUpperCase();

            if (!/^[A-Z0-9]{6}$/.test(code)) {
                return res.status(400).json({
                    error: 'Enter a six-character code'
                });
            }

            const pairing = await Pair.findOneAndUpdate(
                {
                    codeHash: hash(code),
                    expiresAt: { $gt: new Date() },
                    claimedAt: null
                },
                {
                    $set: {
                        claimedAt: new Date(),
                        deviceName: String(
                            req.body?.deviceName || 'Child device'
                        ).slice(0, 80)
                    }
                },
                {
                    new: true
                }
            );

            if (!pairing) {
                return res.status(404).json({
                    error: 'Invalid, expired or already used code'
                });
            }

            const deviceId = randomBytes(16).toString('hex');
            const deviceToken = randomBytes(32).toString('hex');

            await Device.create({
                deviceId,
                deviceName: pairing.deviceName,
                parentId: pairing.parentId,
                tokenHash: hash(deviceToken),
                lastSeen: new Date(),
                consent: {
                    location: true,
                    usage: false
                }
            });

            res.status(201).json({
                deviceId,
                deviceToken
            });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// CHILD HEARTBEAT
// ========================================

app.post(
    '/api/device/heartbeat',
    childAuth,
    async (req, res, next) => {
        try {
            req.device.lastSeen = new Date();

            if (Number.isFinite(req.body?.battery)) {
                req.device.battery = Math.max(
                    0,
                    Math.min(100, req.body.battery)
                );
            }

            await req.device.save();

            res.json({ ok: true });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// CHILD LOCATION UPDATE
// ========================================

app.post(
    '/api/device/location',
    childAuth,
    async (req, res, next) => {
        try {
            const { lat, lng, accuracy } = req.body || {};

            if (
                !Number.isFinite(lat) ||
                !Number.isFinite(lng) ||
                lat < -90 ||
                lat > 90 ||
                lng < -180 ||
                lng > 180
            ) {
                return res.status(400).json({
                    error: 'Invalid coordinates'
                });
            }

            const recordedAt = new Date();

            await Location.create({
                deviceId: req.device.deviceId,
                parentId: req.device.parentId,
                lat,
                lng,
                accuracy: Number.isFinite(accuracy)
                    ? accuracy
                    : null,
                recordedAt
            });

            req.device.location = {
                lat,
                lng,
                accuracy,
                at: recordedAt
            };

            req.device.lastSeen = recordedAt;

            await req.device.save();

            res.status(201).json({
                ok: true,
                recordedAt
            });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// CHILD APP USAGE UPDATE
// ========================================

app.post(
    '/api/device/usage',
    childAuth,
    async (req, res, next) => {
        try {
            if (req.device.consent?.usage !== true) {
                return res.status(403).json({
                    error: 'Usage reporting consent is not enabled'
                });
            }

            const rows = Array.isArray(req.body?.apps)
                ? req.body.apps.slice(0, 100)
                : [];

            const documents = rows
                .filter(item =>
                    item &&
                    typeof item.packageName === 'string' &&
                    Number.isFinite(item.minutes) &&
                    item.minutes >= 0
                )
                .map(item => ({
                    deviceId: req.device.deviceId,
                    parentId: req.device.parentId,
                    packageName: item.packageName.slice(0, 180),
                    appName: String(
                        item.appName || item.packageName
                    ).slice(0, 120),
                    minutes: Math.min(1440, item.minutes),
                    recordedAt: new Date()
                }));

            if (documents.length) {
                await Usage.insertMany(documents);
            }

            res.json({
                ok: true,
                saved: documents.length
            });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// PARENT DEVICE LIST
// ========================================

app.get(
    '/api/parent/devices',
    parentAuth,
    async (req, res, next) => {
        try {
            const devices = await Device.find({
                parentId: req.parentId
            })
                .select('-tokenHash')
                .lean();

            res.json({ devices });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// PARENT DEVICE LOCATIONS
// ========================================

app.get(
    '/api/parent/devices/:id/locations',
    parentAuth,
    async (req, res, next) => {
        try {
            const device = await Device.findOne({
                deviceId: req.params.id,
                parentId: req.parentId
            });

            if (!device) {
                return res.status(404).json({
                    error: 'Device not found'
                });
            }

            const locations = await Location.find({
                deviceId: device.deviceId,
                parentId: req.parentId
            })
                .sort({ recordedAt: -1 })
                .limit(200)
                .lean();

            res.json({ locations });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// PARENT DEVICE USAGE
// ========================================

app.get(
    '/api/parent/devices/:id/usage',
    parentAuth,
    async (req, res, next) => {
        try {
            const device = await Device.findOne({
                deviceId: req.params.id,
                parentId: req.parentId
            });

            if (!device) {
                return res.status(404).json({
                    error: 'Device not found'
                });
            }

            const usage = await Usage.find({
                deviceId: device.deviceId,
                parentId: req.parentId
            })
                .sort({ recordedAt: -1 })
                .limit(200)
                .lean();

            res.json({ usage });
        } catch (error) {
            next(error);
        }
    }
);

// ========================================
// CONSENT-BASED REMOTE ASSISTANCE SIGNALING
// These endpoints exchange WebRTC signaling only. They do not capture media.
// ========================================

app.post('/api/parent/devices/:id/sessions', parentAuth, async (req, res, next) => {
    try {
        const device = await Device.findOne({ deviceId: req.params.id, parentId: req.parentId });
        if (!device) return res.status(404).json({ error: 'Device not found' });
        const mode = String(req.body?.mode || '');
        if (!['camera', 'microphone', 'screen'].includes(mode)) return res.status(400).json({ error: 'Mode must be camera, microphone or screen' });
        const active = await RemoteSession.findOne({ deviceId: device.deviceId, status: { $in: ['pending', 'approved'] }, expiresAt: { $gt: new Date() } });
        if (active) return res.status(409).json({ error: 'A remote assistance session is already active or awaiting approval' });
        const session = await RemoteSession.create({ sessionId: randomBytes(18).toString('hex'), deviceId: device.deviceId, parentId: req.parentId, mode, expiresAt: new Date(Date.now() + 5 * 60 * 1000) });
        res.status(201).json({ sessionId: session.sessionId, mode, status: session.status, expiresAt: session.expiresAt, message: 'Approval request sent. The child must approve it on their device.' });
    } catch (error) { next(error); }
});

app.get('/api/device/sessions/pending', childAuth, async (req, res, next) => {
    try {
        await RemoteSession.updateMany({ deviceId: req.device.deviceId, status: 'pending', expiresAt: { $lte: new Date() } }, { $set: { status: 'expired' } });
        const sessions = await RemoteSession.find({ deviceId: req.device.deviceId, status: 'pending', expiresAt: { $gt: new Date() } }).sort({ createdAt: -1 }).limit(5).select('sessionId mode status createdAt expiresAt').lean();
        res.json({ sessions });
    } catch (error) { next(error); }
});

app.post('/api/device/sessions/:sid/decision', childAuth, async (req, res, next) => {
    try {
        const decision = String(req.body?.decision || '');
        if (!['approve', 'deny'].includes(decision)) return res.status(400).json({ error: 'Decision must be approve or deny' });
        const session = await RemoteSession.findOne({ sessionId: req.params.sid, deviceId: req.device.deviceId, status: 'pending', expiresAt: { $gt: new Date() } });
        if (!session) return res.status(404).json({ error: 'Request not found or expired' });
        session.status = decision === 'approve' ? 'approved' : 'denied';
        if (decision === 'approve') session.approvedAt = new Date();
        await session.save();
        res.json({ sessionId: session.sessionId, status: session.status, mode: session.mode });
    } catch (error) { next(error); }
});

app.get('/api/parent/sessions/:sid', parentAuth, async (req, res, next) => {
    try {
        const session = await RemoteSession.findOne({ sessionId: req.params.sid, parentId: req.parentId }).select('-offer -answer -parentCandidates -childCandidates').lean();
        if (!session) return res.status(404).json({ error: 'Session not found' });
        if (session.status === 'pending' && session.expiresAt <= new Date()) {
            await RemoteSession.updateOne({ _id: session._id }, { $set: { status: 'expired' } }); session.status = 'expired';
        }
        res.json({ session });
    } catch (error) { next(error); }
});

// Offer/answer and ICE candidates are accepted only after child approval.
app.put('/api/parent/sessions/:sid/signal', parentAuth, async (req, res, next) => {
    try {
        const session = await RemoteSession.findOne({ sessionId: req.params.sid, parentId: req.parentId, status: 'approved', expiresAt: { $gt: new Date() } });
        if (!session) return res.status(403).json({ error: 'Session is not approved or has expired' });
        if (req.body?.offer) session.offer = req.body.offer;
        if (Array.isArray(req.body?.candidates)) session.parentCandidates.push(...req.body.candidates.slice(0, 30));
        await session.save(); res.json({ ok: true });
    } catch (error) { next(error); }
});

app.get('/api/parent/sessions/:sid/signal', parentAuth, async (req, res, next) => {
    try {
        const session = await RemoteSession.findOne({ sessionId: req.params.sid, parentId: req.parentId, status: 'approved' });
        if (!session) return res.status(403).json({ error: 'Session is not approved' });
        res.json({ answer: session.answer || null, candidates: session.childCandidates || [] });
    } catch (error) { next(error); }
});

app.put('/api/device/sessions/:sid/signal', childAuth, async (req, res, next) => {
    try {
        const session = await RemoteSession.findOne({ sessionId: req.params.sid, deviceId: req.device.deviceId, status: 'approved', expiresAt: { $gt: new Date() } });
        if (!session) return res.status(403).json({ error: 'Session is not approved or has expired' });
        if (req.body?.answer) session.answer = req.body.answer;
        if (Array.isArray(req.body?.candidates)) session.childCandidates.push(...req.body.candidates.slice(0, 30));
        await session.save(); res.json({ ok: true });
    } catch (error) { next(error); }
});

app.get('/api/device/sessions/:sid/signal', childAuth, async (req, res, next) => {
    try {
        const session = await RemoteSession.findOne({ sessionId: req.params.sid, deviceId: req.device.deviceId, status: 'approved' });
        if (!session) return res.status(403).json({ error: 'Session is not approved' });
        res.json({ offer: session.offer || null, candidates: session.parentCandidates || [] });
    } catch (error) { next(error); }
});

app.post('/api/parent/sessions/:sid/end', parentAuth, async (req, res, next) => {
    try {
        const session = await RemoteSession.findOneAndUpdate({ sessionId: req.params.sid, parentId: req.parentId, status: { $in: ['pending', 'approved'] } }, { $set: { status: 'ended', endedAt: new Date() } }, { new: true });
        if (!session) return res.status(404).json({ error: 'Active session not found' });
        res.json({ ok: true, status: session.status });
    } catch (error) { next(error); }
});

app.post('/api/device/sessions/:sid/end', childAuth, async (req, res, next) => {
    try {
        const session = await RemoteSession.findOneAndUpdate({ sessionId: req.params.sid, deviceId: req.device.deviceId, status: { $in: ['pending', 'approved'] } }, { $set: { status: 'ended', endedAt: new Date() } }, { new: true });
        if (!session) return res.status(404).json({ error: 'Active session not found' });
        res.json({ ok: true, status: session.status });
    } catch (error) { next(error); }
});

// ========================================
// 404 HANDLER
// ========================================

app.use((req, res) => {
    res.status(404).json({
        error: 'API endpoint not found'
    });
});

// ========================================
// GLOBAL ERROR HANDLER
// ========================================

app.use((error, req, res, next) => {
    console.error('API Error:', error.message);

    if (error.message === 'Origin not allowed by CORS') {
        return res.status(403).json({
            error: 'Origin not allowed'
        });
    }

    if (error.code === 11000) {
        return res.status(409).json({
            error: 'Duplicate record'
        });
    }

    res.status(500).json({
        error: 'Internal server error'
    });
});

// ========================================
// DATABASE + SERVER START
// ========================================

try {
    await mongoose.connect(MONGODB_URI, {
        serverSelectionTimeoutMS: 15000
    });

    console.log('MongoDB connected successfully');

    app.listen(PORT, '0.0.0.0', () => {
        console.log('================================');
        console.log('FAMILYGUARD API STARTED');
        console.log(`PORT: ${PORT}`);
        console.log(`ENVIRONMENT: ${NODE_ENV}`);
        console.log('DATABASE: CONNECTED');
        console.log('================================');
    });
} catch (error) {
    console.error('MongoDB connection failed:', error.message);
    process.exit(1);
}