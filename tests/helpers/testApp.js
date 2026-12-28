import crypto from 'node:crypto';
import { after } from 'node:test';
import { SMTPServer } from 'smtp-server';
import request from 'supertest';
import { startFakeSupabase } from './fakeSupabase.js';

export const KEY_SECRET = 'test-key-secret';
export const WEBHOOK_SECRET = 'test-webhook-secret';

const running = [];
after(() => Promise.all(running.map((service) => service.close())));

// A real mail server on this machine that keeps what it receives
async function startMailServer() {
  const inbox = [];
  const state = { failing: false };
  const server = new SMTPServer({
    authOptional: true,
    disabledCommands: ['STARTTLS'],
    allowInsecureAuth: true,
    logger: false,
    onAuth: (auth, session, done) => done(null, { user: auth.username }),
    onRcptTo: (address, session, done) => done(state.failing ? new Error('Mailbox unavailable') : null),
    onData(stream, session, done) {
      let text = '';
      stream.on('data', (chunk) => { text += chunk; });
      stream.on('end', () => {
        inbox.push({ to: session.envelope.rcptTo[0].address, text: text.replace(/=\r\n/g, '') });
        done();
      });
    },
  });
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  return { inbox, state, port: server.server.address().port, close: () => new Promise((r) => { server.close(r); }) };
}

// Razorpay's rules that matter here, without its network
function stubRazorpay(razorpay) {
  const orders = new Map();
  const payments = new Map();
  const state = { refundsFail: false, refundCalls: 0 };
  const failure = (description) => ({ statusCode: 400, error: { description } });
  const find = (map, id) => {
    if (!map.has(id)) throw failure('The id provided does not exist');
    return map.get(id);
  };
  razorpay.orders.create = async (options) => {
    if (!Number.isInteger(options.amount) || options.amount < 100) throw failure('Invalid amount');
    if (options.receipt.length > 40) throw failure('Receipt is too long');
    const notes = Object.values(options.notes);
    if (notes.length > 15 || notes.some((n) => String(n).length > 256)) throw failure('Invalid notes');
    const order = { id: `order_${crypto.randomUUID().slice(0, 14)}`, ...options };
    orders.set(order.id, order);
    return order;
  };
  razorpay.orders.fetch = async (id) => find(orders, id);
  razorpay.payments.fetch = async (id) => ({ ...find(payments, id) });
  razorpay.payments.capture = async (id) => {
    const payment = find(payments, id);
    if (payment.status !== 'authorized') throw failure('This payment has already been captured');
    payment.status = 'captured';
    return { ...payment };
  };
  razorpay.payments.refund = async (id) => {
    state.refundCalls += 1;
    if (state.refundsFail) throw failure('Refund could not be processed');
    const payment = find(payments, id);
    if (payment.status !== 'captured') throw failure('The payment has been fully refunded already');
    Object.assign(payment, { status: 'refunded', amount_refunded: payment.amount });
    return { id: `rfnd_${id.slice(4)}` };
  };
  return {
    orders,
    payments,
    state,
    // What the customer does in the checkout window
    pay(orderId, status = 'captured') {
      const { amount, currency } = find(orders, orderId);
      const id = `pay_${crypto.randomUUID().slice(0, 14)}`;
      payments.set(id, { id, order_id: orderId, amount, currency, status, amount_refunded: 0 });
      const signature = crypto.createHmac('sha256', KEY_SECRET).update(`${orderId}|${id}`).digest('hex');
      return { razorpay_order_id: orderId, razorpay_payment_id: id, razorpay_signature: signature };
    },
  };
}

/**
 * Start the real API against local stand-ins. The project's .env is never read,
 * so tests cannot reach the live database, mailbox or payment account.
 */
export async function startTestApp() {
  const [supabase, mail] = await Promise.all([startFakeSupabase(), startMailServer()]);
  Object.assign(process.env, {
    NODE_ENV: 'test',
    DOTENV_CONFIG_PATH: 'tests/no-such.env',
    DOTENV_CONFIG_QUIET: 'true',
    SUPABASE_URL: supabase.url,
    SUPABASE_ANON_KEY: 'anon-key',
    SUPABASE_SERVICE_ROLE_KEY: 'service-key',
    RAZORPAY_KEY_ID: 'rzp_test_key',
    RAZORPAY_KEY_SECRET: KEY_SECRET,
    RAZORPAY_WEBHOOK_SECRET: WEBHOOK_SECRET,
    EMAIL_PROVIDER: 'smtp',
    SMTP_HOST: '127.0.0.1',
    SMTP_PORT: String(mail.port),
    SMTP_SECURE: 'false',
    SMTP_USER: 'bookings@turftrack.test',
    SMTP_PASS: 'password',
    RESEND_API_KEY: '',
    EXPOSE_DEV_OTP: 'false',
    CORS_ORIGINS: '',
  });
  const { default: app } = await import('../../server.js');
  const { razorpay } = await import('../../src/config/razorpay.js');
  const payments = stubRazorpay(razorpay);
  running.push(supabase, mail);

  const { db } = supabase;
  const call = (method, path, token, body) => {
    const req = request(app)[method](path);
    if (token) req.set('Authorization', `Bearer ${token}`);
    return body === undefined ? req : req.send(body);
  };

  let userCount = 0;
  return {
    app,
    db,
    mail,
    payments,
    get: (path, token) => call('get', path, token),
    post: (path, token, body = {}) => call('post', path, token, body),
    put: (path, token, body = {}) => call('put', path, token, body),
    del: (path, token) => call('delete', path, token),

    async createUser(role = 'user', { password = 'secret123' } = {}) {
      userCount += 1;
      const email = `${role}${userCount}@example.com`;
      const { rows: [{ id }] } = await db.query(
        'insert into auth.users (email, password, user_metadata) values ($1, $2, $3) returning id',
        [email, password, { name: `${role} ${userCount}` }]);
      await db.query('insert into profiles (id, name, phone, role, email) values ($1, $2, $3, $4, $5)',
        [id, `${role} ${userCount}`, '9876543210', role, email]);
      const res = await call('post', '/api/auth/login', null, { email, password });
      return { id, email, password, token: res.body.token };
    },

    async createTurf(ownerId, fields = {}) {
      const turf = { name: 'Green Arena', location: 'Kochi', price: 1000, open: '06:00', close: '23:00', coordinates: null, ...fields };
      const { rows } = await db.query(
        `insert into turfs (name, location, price_per_hour, operating_hours, owner, location_coordinates)
         values ($1, $2, $3, $4, $5, $6) returning *`,
        [turf.name, turf.location, turf.price, { open: turf.open, close: turf.close }, ownerId, turf.coordinates]);
      return rows[0];
    },

    async booking(id) {
      return (await db.query('select * from bookings where id = $1', [id])).rows[0];
    },
  };
}

/** The date (YYYY-MM-DD) in India, a number of hours from now */
export const indiaDate = (hoursFromNow = 0) =>
  new Date(Date.now() + (hoursFromNow + 5.5) * 3600_000).toISOString().slice(0, 10);

export const bookingRequest = (turf, fields = {}) => ({
  turfId: turf.id,
  date: indiaDate(5 * 24),
  startTime: '10:00',
  endTime: '12:00',
  userName: 'Asha',
  userEmail: 'asha@example.com',
  userPhone: '9876543210',
  ...fields,
});
