const express = require('express');
const crypto = require('crypto');
const { Cashfree, CFEnvironment } = require("cashfree-pg");

const app = express();
const PORT = process.env.PORT || 3000;

// Cashfree Setup (Live करने पर SANDBOX की जगह PRODUCTION कर दें)
const cashfree = new Cashfree(
    CFEnvironment.SANDBOX,
    process.env.CASHFREE_CLIENT_ID,
    process.env.CASHFREE_SECRET_KEY
);

// Webhook signature verification के लिए raw body
app.use(express.json({
    verify: (req, res, buf) => {
        req.rawBody = buf.toString();
    }
}));

// Server health check
app.get('/', (req, res) => {
    res.status(200).send('Cashfree Server is running!');
});

// 1. नया Cashfree Order बनाने के लिए (POST)
app.post('/createCashfreeOrder', async (req, res) => {
    try {
        const { orderId, orderAmount, customerName, customerPhone, customerEmail } = req.body;

        const orderRequest = {
            order_id: orderId || `order_${Date.now()}`,
            order_amount: parseFloat(orderAmount),
            order_currency: "INR",
            customer_details: {
                customer_id: customerPhone || "default_customer",
                customer_name: customerName || "Customer",
                customer_email: customerEmail || "customer@example.com",
                customer_phone: customerPhone || "9999999999"
            }
        };

        const response = await cashfree.PGCreateOrder("2023-08-01", orderRequest);
        res.status(200).json(response.data);
    } catch (error) {
        console.error("Create Order Error:", error.response?.data || error.message);
        res.status(500).json({
            error: "Order create nahi ho paya",
            details: error.response?.data || error.message
        });
    }
});

// 2. Order का Payment Status चेक करने के लिए (GET)
app.get('/verifyCashfreeOrder/:orderId', async (req, res) => {
    try {
        const { orderId } = req.params;
        const response = await cashfree.PGFetchOrder("2023-08-01", orderId);
        res.status(200).json(response.data);
    } catch (error) {
        console.error("Verify Order Error:", error.response?.data || error.message);
        res.status(500).json({
            error: "Order verify nahi ho paya",
            details: error.response?.data || error.message
        });
    }
});

// 3. Cashfree Webhook Endpoint (POST)
app.post('/webhook', (req, res) => {
    try {
        const signature = req.headers['x-webhook-signature'];
        const timestamp = req.headers['x-webhook-timestamp'];

        if (signature && timestamp && process.env.CASHFREE_SECRET_KEY) {
            const data = timestamp + req.rawBody;
            const expectedSignature = crypto
                .createHmac('sha256', process.env.CASHFREE_SECRET_KEY)
                .update(data)
                .digest('base64');

            if (signature !== expectedSignature) {
                return res.status(400).send('Invalid signature');
            }
        }

        const event = req.body;
        console.log('Cashfree Webhook Received:', JSON.stringify(event));

        // यहाँ आप पेमेंट कन्फर्म होने पर Firebase/DB अपडेट लॉजिक जोड़ सकते हैं
        res.status(200).send('OK');
    } catch (error) {
        console.error('Webhook Error:', error.message);
        res.status(500).send('Webhook Error');
    }
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
