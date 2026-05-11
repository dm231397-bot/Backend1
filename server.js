// server.js
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

// Middlewares
app.use(cors());
app.use(express.json());

// MongoDB connection
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true
})
.then(() => console.log("MongoDB connected"))
.catch(err => console.log(err));

// ----- SCHEMAS -----
const deviceSchema = new mongoose.Schema({
  deviceName: String,
  lastActive: Date
});

const userSchema = new mongoose.Schema({
  firstName: String,
  lastName: String,
  phone: String,
  email: { type: String, unique: true },
  password: String,
  dob: Date,
  username: String,
  wallet: { type: Number, default: 1000 },
  devices: [deviceSchema],
  lastCommit: { repo: String, message: String, timestamp: Date }
});

const User = mongoose.model('User', userSchema);

// ----- ROUTES -----

// Signup
app.post('/api/signup', async (req, res) => {
  const { firstName, lastName, phone, email, password } = req.body;

  if(!firstName || !lastName || !phone || !email || !password) {
    return res.status(400).json({ message: "Fill all fields" });
  }

  const existing = await User.findOne({ email });
  if(existing) return res.status(400).json({ message: "Email already exists" });

  const hashedPassword = await bcrypt.hash(password, 10);

  const user = new User({ firstName, lastName, phone, email, password: hashedPassword });
  await user.save();

  res.json({ message: "Signup successful" });
});

// Login
app.post('/api/login', async (req, res) => {
  const { email, password, deviceName } = req.body;

  const user = await User.findOne({ email });
  if(!user) return res.status(400).json({ message: "User not found" });

  const isMatch = await bcrypt.compare(password, user.password);
  if(!isMatch) return res.status(400).json({ message: "Invalid password" });

  // Add device
  user.devices.push({ deviceName, lastActive: new Date() });
  await user.save();

  // JWT Token
  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '7d' });

  res.json({ token, user });
});

// Get User Dashboard
app.get('/api/dashboard', async (req, res) => {
  const token = req.headers['authorization'];
  if(!token) return res.status(401).json({ message: "No token" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.id);
    res.json({ user });
  } catch(err) {
    res.status(401).json({ message: "Invalid token" });
  }
});

// Update Wallet (e.g., after bet/cashout)
app.post('/api/wallet/update', async (req, res) => {
  const { token, amount } = req.body;

  if(!token) return res.status(401).json({ message: "No token" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.id);
    user.wallet += amount;
    await user.save();
    res.json({ wallet: user.wallet });
  } catch(err) {
    res.status(401).json({ message: "Invalid token" });
  }
});

// Get Devices
app.get('/api/devices', async (req, res) => {
  const token = req.headers['authorization'];
  if(!token) return res.status(401).json({ message: "No token" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.id);
    res.json({ devices: user.devices });
  } catch(err) {
    res.status(401).json({ message: "Invalid token" });
  }
});

// Remove device
app.post('/api/devices/logout', async (req, res) => {
  const { token, deviceId } = req.body;
  if(!token) return res.status(401).json({ message: "No token" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await User.findById(decoded.id);
    user.devices = user.devices.filter(d => d._id.toString() !== deviceId);
    await user.save();
    res.json({ message: "Device removed" });
  } catch(err) {
    res.status(401).json({ message: "Invalid token" });
  }
});

// Start server
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
