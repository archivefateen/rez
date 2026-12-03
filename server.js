require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const session = require("express-session");
const MongoStore = require("connect-mongo");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const Razorpay = require("razorpay");

const app = express();
const PORT = process.env.PORT || 3000;

const required = ["MONGODB_URI", "SESSION_SECRET", "RAZORPAY_KEY_ID", "RAZORPAY_KEY_SECRET"];
for (const key of required) {
  if (!process.env[key]) {
    console.error(`Missing ${key}. Copy .env.example to .env and fill it in.`);
    process.exit(1);
  }
}

const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET
});

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true }
}, { timestamps: true });

const walletSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, unique: true },
  balancePaise: { type: Number, default: 0, min: 0 }
}, { timestamps: true });

const transactionSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
  type: { type: String, enum: ["CREDIT", "DEBIT"], required: true },
  amountPaise: { type: Number, required: true, min: 1 },
  referenceId: { type: String, required: true, unique: true },
  description: { type: String, required: true }
}, { timestamps: true });

const paymentOrderSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
  razorpayOrderId: { type: String, required: true, unique: true },
  amountPaise: { type: Number, required: true },
  status: { type: String, enum: ["CREATED", "PAID"], default: "CREATED" }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);
const Wallet = mongoose.model("Wallet", walletSchema);
const Transaction = mongoose.model("Transaction", transactionSchema);
const PaymentOrder = mongoose.model("PaymentOrder", paymentOrderSchema);

app.use(express.json());
app.use(session({
  name: "wallet.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({ mongoUrl: process.env.MONGODB_URI }),
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));
app.use(express.static(path.join(__dirname, "public")));

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Please log in first." });
  next();
}

function validAmount(amount) {
  return Number.isSafeInteger(amount) && amount >= 100 && amount <= 10000000;
}

app.post("/api/register", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
      return res.status(400).json({ error: "Enter a valid email and password of at least 8 characters." });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const user = await User.create({ email, passwordHash });
    await Wallet.create({ userId: user._id, balancePaise: 0 });
    req.session.userId = String(user._id);
    res.json({ success: true, email: user.email });
  } catch (err) {
    if (err.code === 11000) return res.status(409).json({ error: "An account with this email already exists." });
    console.error(err);
    res.status(500).json({ error: "Registration failed." });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const user = await User.findOne({ email });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({ error: "Invalid email or password." });
    }
    req.session.userId = String(user._id);
    res.json({ success: true, email: user.email });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Login failed." });
  }
});

app.post("/api/logout", requireAuth, (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

app.get("/api/me", requireAuth, async (req, res) => {
  const user = await User.findById(req.session.userId).select("email");
  res.json({ email: user.email });
});

app.get("/api/wallet", requireAuth, async (req, res) => {
  const userId = req.session.userId;
  const wallet = await Wallet.findOne({ userId });
  const transactions = await Transaction.find({ userId }).sort({ createdAt: -1 }).limit(30).lean();
  res.json({
    balancePaise: wallet ? wallet.balancePaise : 0,
    transactions
  });
});

app.post("/api/wallet/create-order", requireAuth, async (req, res) => {
  try {
    const rupees = Number(req.body.amountRupees);
    if (!Number.isSafeInteger(rupees) || rupees < 1 || rupees > 100000) {
      return res.status(400).json({ error: "Enter a whole amount between ₹1 and ₹1,00,000." });
    }
    const amountPaise = rupees * 100;
    const order = await razorpay.orders.create({
      amount: amountPaise,
      currency: "INR",
      receipt: `wallet_${crypto.randomBytes(8).toString("hex")}`,
      notes: { userId: String(req.session.userId), purpose: "wallet_topup" }
    });
    await PaymentOrder.create({
      userId: req.session.userId,
      razorpayOrderId: order.id,
      amountPaise,
      status: "CREATED"
    });
    res.json({ id: order.id, amount: order.amount, currency: order.currency, keyId: process.env.RAZORPAY_KEY_ID });
  } catch (err) {
    console.error("RAZORPAY ERROR:", err);
    res.status(500).json({
      error: err.error?.description || err.message || "Could not create Razorpay order."
    });
  }
});

app.post("/api/wallet/verify-payment", requireAuth, async (req, res) => {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
  if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    return res.status(400).json({ error: "Missing payment details." });
  }

  try {
    const paymentOrder = await PaymentOrder.findOne({
      razorpayOrderId: razorpay_order_id,
      userId: req.session.userId
    });
    if (!paymentOrder) return res.status(404).json({ error: "Payment order not found." });

    const expected = crypto
      .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`)
      .digest();

    let received;
    try { received = Buffer.from(razorpay_signature, "hex"); }
    catch { return res.status(400).json({ error: "Invalid signature." }); }

    if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
      return res.status(400).json({ error: "Payment signature verification failed." });
    }

    // Confirm the payment with Razorpay itself, not just the browser callback.
    const payment = await razorpay.payments.fetch(razorpay_payment_id);
    if (
      payment.order_id !== razorpay_order_id ||
      payment.amount !== paymentOrder.amountPaise ||
      payment.currency !== "INR" ||
      !["captured"].includes(payment.status)
    ) {
      return res.status(400).json({ error: "Payment is not captured or does not match this order." });
    }

    // Atomic MongoDB transaction: one ledger entry and one wallet credit.
    const mongoSession = await mongoose.startSession();
    try {
      await mongoSession.withTransaction(async () => {
        const freshOrder = await PaymentOrder.findOne({
          razorpayOrderId: razorpay_order_id,
          userId: req.session.userId
        }).session(mongoSession);

        if (!freshOrder) throw new Error("Order not found.");
        if (freshOrder.status === "PAID") return;

        await Transaction.create([{
          userId: req.session.userId,
          type: "CREDIT",
          amountPaise: freshOrder.amountPaise,
          referenceId: `razorpay:${razorpay_payment_id}`,
          description: "Wallet deposit"
        }], { session: mongoSession });

        await Wallet.updateOne(
          { userId: req.session.userId },
          { $inc: { balancePaise: freshOrder.amountPaise }, $setOnInsert: { userId: req.session.userId } },
          { upsert: true, session: mongoSession }
        );

        freshOrder.status = "PAID";
        await freshOrder.save({ session: mongoSession });
      });
    } finally {
      await mongoSession.endSession();
    }

    const wallet = await Wallet.findOne({ userId: req.session.userId });
    res.json({ success: true, balancePaise: wallet.balancePaise });
  } catch (err) {
    // A repeated request for an already credited payment is safe.
    if (err.code === 11000) {
      const wallet = await Wallet.findOne({ userId: req.session.userId });
      return res.json({ success: true, alreadyProcessed: true, balancePaise: wallet.balancePaise });
    }
    console.error(err);
    res.status(500).json({ error: "Could not verify/credit payment. Check payment status before retrying." });
  }
});

// Demo purchase endpoint. In a real shop, create/validate the order server-side here.
app.post("/api/wallet/spend", requireAuth, async (req, res) => {
  const amountPaise = Number(req.body.amountPaise);
  const orderId = String(req.body.orderId || "");
  if (!Number.isSafeInteger(amountPaise) || amountPaise < 1 || !/^[a-zA-Z0-9_-]{8,80}$/.test(orderId)) {
    return res.status(400).json({ error: "Invalid amount or order reference." });
  }

  const mongoSession = await mongoose.startSession();
  try {
    await mongoSession.withTransaction(async () => {
      // Reserve/deduct only if enough funds are available.
      const wallet = await Wallet.findOneAndUpdate(
        { userId: req.session.userId, balancePaise: { $gte: amountPaise } },
        { $inc: { balancePaise: -amountPaise } },
        { new: true, session: mongoSession }
      );
      if (!wallet) throw new Error("INSUFFICIENT_BALANCE");

      await Transaction.create([{
        userId: req.session.userId,
        type: "DEBIT",
        amountPaise,
        referenceId: `purchase:${orderId}`,
        description: "Website purchase"
      }], { session: mongoSession });
    });
    const wallet = await Wallet.findOne({ userId: req.session.userId });
    res.json({ success: true, balancePaise: wallet.balancePaise });
  } catch (err) {
    if (err.message === "INSUFFICIENT_BALANCE") return res.status(400).json({ error: "Insufficient wallet balance." });
    if (err.code === 11000) return res.status(409).json({ error: "This order has already been charged." });
    console.error(err);
    res.status(500).json({ error: "Wallet purchase failed." });
  } finally {
    await mongoSession.endSession();
  }
});

app.get("/health", (req, res) => res.json({ ok: true }));

let mongoConnection;

async function connectToDatabase() {
  if (mongoose.connection.readyState === 1) return;

  if (!mongoConnection) {
    mongoConnection = mongoose.connect(process.env.MONGODB_URI)
      .catch(err => {
        mongoConnection = null;
        throw err;
      });
  }

  await mongoConnection;
}

module.exports = async (req, res) => {
  try {
    await connectToDatabase();
    return app(req, res);
  } catch (err) {
    console.error("MongoDB connection failed:", err);
    return res.status(500).json({ error: "Database connection failed." });
  }
};
