import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import mongoose from 'mongoose';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { randomBytes, createHash } from 'node:crypto';
import dns from "node:dns";

dns.setServers(["8.8.8.8", "1.1.1.1"]);

const app=express();
const JWT_SECRET=process.env.JWT_SECRET;
if(!process.env.MONGODB_URI || !JWT_SECRET || JWT_SECRET.length<32){console.error('Set MONGODB_URI and JWT_SECRET (32+ chars) in backend/.env');process.exit(1)}
app.use(helmet()); app.use(cors({origin:process.env.CORS_ORIGIN?.split(',')??true})); app.use(express.json({limit:'32kb'})); app.use(rateLimit({windowMs:60000,limit:120,standardHeaders:true,legacyHeaders:false}));
const hash=s=>createHash('sha256').update(String(s)).digest('hex');
const Parent=mongoose.model('Parent',new mongoose.Schema({email:{type:String,unique:true,lowercase:true},passwordHash:String,name:String},{timestamps:true}));
const Pair=mongoose.model('Pairing',new mongoose.Schema({codeHash:{type:String,unique:true},parentId:{type:mongoose.Schema.Types.ObjectId,required:true},expiresAt:Date,claimedAt:Date,deviceName:String},{timestamps:true}).index({expiresAt:1},{expireAfterSeconds:0}));
const Device=mongoose.model('Device',new mongoose.Schema({deviceId:{type:String,unique:true},deviceName:String,parentId:{type:mongoose.Schema.Types.ObjectId,required:true},tokenHash:String,lastSeen:Date,battery:Number,location:{lat:Number,lng:Number,accuracy:Number,at:Date},consent:{location:Boolean,usage:Boolean}},{timestamps:true}));
const Location=mongoose.model('Location',new mongoose.Schema({deviceId:String,parentId:mongoose.Schema.Types.ObjectId,lat:Number,lng:Number,accuracy:Number,recordedAt:Date},{timestamps:true}).index({deviceId:1,recordedAt:-1}));
const Usage=mongoose.model('Usage',new mongoose.Schema({deviceId:String,parentId:mongoose.Schema.Types.ObjectId,packageName:String,appName:String,minutes:Number,recordedAt:Date},{timestamps:true}));
const sign=p=>jwt.sign({sub:String(p._id)},JWT_SECRET,{expiresIn:'30d'});
function parentAuth(req,res,next){try{const t=(req.headers.authorization||'').replace(/^Bearer /,'');const d=jwt.verify(t,JWT_SECRET);req.parentId=d.sub;next()}catch{return res.status(401).json({error:'Parent login required'})}}
async function childAuth(req,res,next){const token=String(req.header('x-device-token')||'');if(!token)return res.status(401).json({error:'Device token required'});const d=await Device.findOne({tokenHash:hash(token)});if(!d)return res.status(401).json({error:'Invalid device token'});req.device=d;next()}
app.get('/health',(_,r)=>r.json({ok:true,service:'familyguard-api',database:mongoose.connection.readyState===1?'connected':'disconnected'}));
app.post('/api/parent/register',async(req,res)=>{const {name,email,password}=req.body||{};if(!name||!/^\S+@\S+\.\S+$/.test(String(email))||String(password||'').length<10)return res.status(400).json({error:'Name, valid email and password of at least 10 characters are required'});if(await Parent.exists({email:String(email).toLowerCase()}))return res.status(409).json({error:'Email already registered'});const p=await Parent.create({name:String(name).slice(0,80),email:String(email).toLowerCase(),passwordHash:await bcrypt.hash(password,12)});res.status(201).json({token:sign(p),parent:{name:p.name,email:p.email}})});
app.post('/api/parent/login',async(req,res)=>{const p=await Parent.findOne({email:String(req.body?.email||'').toLowerCase()});if(!p||!await bcrypt.compare(String(req.body?.password||''),p.passwordHash))return res.status(401).json({error:'Invalid email or password'});res.json({token:sign(p),parent:{name:p.name,email:p.email}})});
app.post('/api/pairing/create',parentAuth,async(req,res)=>{const code=randomBytes(5).toString('hex').slice(0,6).toUpperCase();await Pair.create({codeHash:hash(code),parentId:req.parentId,expiresAt:new Date(Date.now()+10*60*1000)});res.status(201).json({code,expiresInSeconds:600})});
app.post('/api/pairing/claim',async(req,res)=>{const code=String(req.body?.code||'').toUpperCase();if(!/^[A-Z0-9]{6}$/.test(code))return res.status(400).json({error:'Enter a six-character code'});const p=await Pair.findOneAndUpdate({codeHash:hash(code),expiresAt:{$gt:new Date()},claimedAt:null},{$set:{claimedAt:new Date(),deviceName:String(req.body?.deviceName||'Child device').slice(0,80)}},{new:true});if(!p)return res.status(404).json({error:'Invalid, expired or already used code'});const deviceId=randomBytes(16).toString('hex'),token=randomBytes(32).toString('hex');await Device.create({deviceId,deviceName:p.deviceName,parentId:p.parentId,tokenHash:hash(token),lastSeen:new Date(),consent:{location:true}});res.status(201).json({deviceId,deviceToken:token})});
app.post('/api/device/heartbeat',childAuth,async(req,res)=>{req.device.lastSeen=new Date();if(Number.isFinite(req.body?.battery))req.device.battery=Math.max(0,Math.min(100,req.body.battery));await req.device.save();res.json({ok:true})});
app.post('/api/device/location',childAuth,async(req,res)=>{const {lat,lng,accuracy}=req.body||{};if(!Number.isFinite(lat)||!Number.isFinite(lng)||lat < -90||lat>90||lng < -180||lng>180)return res.status(400).json({error:'Invalid coordinates'});const at=new Date();await Location.create({deviceId:req.device.deviceId,parentId:req.device.parentId,lat,lng,accuracy:Number(accuracy)||null,recordedAt:at});req.device.location={lat,lng,accuracy,at};req.device.lastSeen=at;await req.device.save();res.status(201).json({ok:true,recordedAt:at})});
app.post('/api/device/usage',childAuth,async(req,res)=>{const rows=Array.isArray(req.body?.apps)?req.body.apps.slice(0,100):[];const docs=rows.filter(x=>x&&typeof x.packageName==='string'&&Number.isFinite(x.minutes)&&x.minutes>=0).map(x=>({deviceId:req.device.deviceId,parentId:req.device.parentId,packageName:x.packageName.slice(0,180),appName:String(x.appName||x.packageName).slice(0,120),minutes:Math.min(1440,x.minutes),recordedAt:new Date()}));if(docs.length)await Usage.insertMany(docs);res.json({ok:true,saved:docs.length})});
app.get('/api/parent/devices',parentAuth,async(req,res)=>{const ds=await Device.find({parentId:req.parentId}).select('-tokenHash').lean();res.json({devices:ds})});
app.get('/api/parent/devices/:id/locations',parentAuth,async(req,res)=>{const d=await Device.findOne({deviceId:req.params.id,parentId:req.parentId});if(!d)return res.status(404).json({error:'Device not found'});const rows=await Location.find({deviceId:d.deviceId,parentId:req.parentId}).sort({recordedAt:-1}).limit(200).lean();res.json({locations:rows})});
app.get('/api/parent/devices/:id/usage',parentAuth,async(req,res)=>{const d=await Device.findOne({deviceId:req.params.id,parentId:req.parentId});if(!d)return res.status(404).json({error:'Device not found'});const rows=await Usage.find({deviceId:d.deviceId,parentId:req.parentId}).sort({recordedAt:-1}).limit(200).lean();res.json({usage:rows})});
app.use((e,req,res,next)=>{console.error(e);res.status(500).json({error:'Internal server error'})});
await mongoose.connect(process.env.MONGODB_URI);const port=Number(process.env.PORT||5000);app.listen(port,'0.0.0.0',()=>console.log(`FamilyGuard API listening on ${port}; MongoDB connected`));
