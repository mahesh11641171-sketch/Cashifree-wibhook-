const express = require('express');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// Cashfree सिग्नेचर वेरिफिकेशन के लिए Raw Request Body को सेव करना ज़रूरी है
app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));

// हेल्थ चेक रूट (यह देखने के लिए कि सर्वर Render पर सही चल रहा है या नहीं)
app.get('/', (req, res) => {
  res.status(200).send('Cashfree Webhook Server is running!');
});

// Cashfree Webhook रूट
app.post('/webhook', (req, res) => {
  try {
    const signature = req.headers['x-webhook-signature'];
    const timestamp = req.headers['x-webhook-timestamp'];
    const secretKey = process.env.CASHFREE_SECRET_KEY;

    // जांचें कि Environment Variable में Secret Key सेट है या नहीं
    if (!secretKey) {
      console.error('Error: CASHFREE_SECRET_KEY environment variable is missing.');
      return res.status(500).send('Server configuration error');
    }

    // जांचें कि आवश्यक हेडर्स मौजूद हैं या नहीं
    if (!signature || !timestamp || !req.rawBody) {
      return res.status(400).send('Missing required webhook headers or body');
    }

    // सिग्नेचर वेरिफिकेशन: timestamp + rawBody को जोड़कर HMAC-SHA256 हैश बनाएं
    const payload = timestamp + req.rawBody;
    const expectedSignature = crypto
      .createHmac('sha256', secretKey)
      .update(payload)
      .digest('base64');

    // टाइमिंग अटैक से बचने के लिए सुरक्षित तुलना (timingSafeEqual)
    const isValid =
      signature.length === expectedSignature.length &&
      crypto.timingSafeEqual(
        Buffer.from(signature, 'utf8'),
        Buffer.from(expectedSignature, 'utf8')
      );

    if (!isValid) {
      console.warn('Invalid Cashfree webhook signature detected!');
      return res.status(401).send('Invalid signature');
    }

    // --- वेरिफिकेशन सफल! अब यहाँ इवेंट डेटा प्रोसेस करें ---
    const eventData = req.body;
    const eventType = eventData.type;
    console.log(`Verified Cashfree Event Received: ${eventType}`);

    if (eventType === 'PAYMENT_SUCCESS_WEBHOOK') {
      const orderId = eventData.data?.order?.order_id;
      const paymentAmount = eventData.data?.payment?.payment_amount;
      const cfPaymentId = eventData.data?.payment?.cf_payment_id;
      const paymentGroup = eventData.data?.payment?.payment_group; // जैसे upi, card आदि

      console.log('Payment Success:', {
        orderId,
        paymentAmount,
        cfPaymentId,
        paymentGroup
      });

      // TODO: भविष्य में आप यहाँ Firebase Admin SDK जोड़कर सीधे अपने ऐप के
      // Firestore/Realtime Database में ऑर्डर को 'Paid' मार्क कर सकते हैं।
    }

    // Cashfree को 200 OK भेजना ज़रूरी है ताकि वह दोबारा रिक्वेस्ट न भेजे
    return res.status(200).json({ status: 'ok', message: 'Webhook verified' });

  } catch (error) {
    console.error('Webhook processing error:', error);
    return res.status(500).send('Internal Server Error');
  }
});

app.listen(PORT, () => {
  console.log(`Server is listening on port ${PORT}`);
});
