// LumiPlay Toys - Full-Featured REST API & Static Server (Zero-Dependency)

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = __dirname;
const DB_FILE = path.join(__dirname, 'data', 'db.json');

// In-memory active session tokens: token -> { adminId, email, expiresAt }
const ACTIVE_SESSIONS = new Map();

// Helper: Ensure DB file exists
function readDB() {
  try {
    if (!fs.existsSync(DB_FILE)) {
      const dir = path.dirname(DB_FILE);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(DB_FILE, JSON.stringify({ admins: [], settings: {}, promos: [], products: [], orders: [], reviews: [], inquiries: [] }, null, 2));
    }
    const data = fs.readFileSync(DB_FILE, 'utf-8');
    return JSON.parse(data);
  } catch (err) {
    console.error('Error reading database:', err);
    return { admins: [], settings: {}, promos: [], products: [], orders: [], reviews: [], inquiries: [] };
  }
}

function writeDB(data) {
  try {
    const dir = path.dirname(DB_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf-8');
    return true;
  } catch (err) {
    console.error('Error writing database:', err);
    return false;
  }
}

// Generate token
function generateToken(admin) {
  const token = 'lumi_' + crypto.randomBytes(24).toString('hex');
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000; // 24 hours
  ACTIVE_SESSIONS.set(token, {
    id: admin.id,
    name: admin.name,
    email: admin.email,
    role: admin.role,
    expiresAt
  });
  return token;
}

// Verify token
function verifyToken(req) {
  const authHeader = req.headers['authorization'] || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const token = match[1].trim();
  const session = ACTIVE_SESSIONS.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    ACTIVE_SESSIONS.delete(token);
    return null;
  }
  return session;
}

// Parse JSON Body
function parseBody(req) {
  return new Promise((resolve) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk.toString();
      if (body.length > 1e7) { // 10MB limit
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        resolve({});
      }
    });
  });
}

// Send JSON response
function sendJson(res, statusCode, data) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization'
  });
  res.end(JSON.stringify(data));
}

// MIME Types for static files
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav'
};

const server = http.createServer(async (req, res) => {
  // CORS Preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400'
    });
    res.end();
    return;
  }

  const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost:3000'}`);
  const pathname = parsedUrl.pathname;
  const method = req.method.toUpperCase();

  // ================= API ROUTES =================
  if (pathname.startsWith('/api/')) {
    // --- 1. AUTH ROUTES ---
    if (pathname === '/api/auth/login' && method === 'POST') {
      const body = await parseBody(req);
      const { email, password } = body;
      const db = readDB();
      const admin = db.admins.find(a => a.email.toLowerCase() === (email || '').toLowerCase().trim());

      if (admin && admin.password === password) {
        admin.lastLogin = new Date().toISOString();
        writeDB(db);
        const token = generateToken(admin);
        return sendJson(res, 200, {
          success: true,
          token,
          user: { id: admin.id, name: admin.name, email: admin.email, role: admin.role }
        });
      }
      return sendJson(res, 401, { success: false, error: 'Invalid email or password' });
    }

    if (pathname === '/api/auth/me' && method === 'GET') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Unauthorized or expired session' });
      return sendJson(res, 200, { success: true, user: session });
    }

    if (pathname === '/api/auth/logout' && method === 'POST') {
      const authHeader = req.headers['authorization'] || '';
      const match = authHeader.match(/^Bearer\s+(.+)$/i);
      if (match) ACTIVE_SESSIONS.delete(match[1].trim());
      return sendJson(res, 200, { success: true, message: 'Logged out' });
    }

    if (pathname === '/api/auth/change-password' && method === 'POST') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Unauthorized' });
      const body = await parseBody(req);
      const { currentPassword, newPassword } = body;
      if (!newPassword || newPassword.length < 6) {
        return sendJson(res, 400, { success: false, error: 'New password must be at least 6 characters' });
      }
      const db = readDB();
      const admin = db.admins.find(a => a.id === session.id);
      if (!admin || admin.password !== currentPassword) {
        return sendJson(res, 400, { success: false, error: 'Current password is incorrect' });
      }
      admin.password = newPassword;
      writeDB(db);
      return sendJson(res, 200, { success: true, message: 'Password successfully updated' });
    }

    // --- 2. PRODUCTS ROUTES ---
    if (pathname === '/api/products' && method === 'GET') {
      const db = readDB();
      let products = db.products || [];
      const category = parsedUrl.searchParams.get('category');
      const age = parsedUrl.searchParams.get('age');
      const search = parsedUrl.searchParams.get('search');

      if (category && category !== 'all') {
        products = products.filter(p => p.category === category);
      }
      if (age && age !== 'all') {
        products = products.filter(p => p.ageGroup === age);
      }
      if (search) {
        const q = search.toLowerCase();
        products = products.filter(p =>
          p.name.toLowerCase().includes(q) ||
          (p.description && p.description.toLowerCase().includes(q))
        );
      }
      return sendJson(res, 200, { success: true, count: products.length, products });
    }

    if (pathname.match(/^\/api\/products\/([^\/]+)$/) && method === 'GET') {
      const id = pathname.split('/')[3];
      const db = readDB();
      const product = (db.products || []).find(p => p.id === id);
      if (!product) return sendJson(res, 404, { success: false, error: 'Product not found' });
      return sendJson(res, 200, { success: true, product });
    }

    if (pathname === '/api/products' && method === 'POST') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const body = await parseBody(req);
      if (!body.name || !body.price) {
        return sendJson(res, 400, { success: false, error: 'Product name and price are required' });
      }
      const db = readDB();
      const newProduct = {
        id: 'toy-' + (Date.now() % 1000000),
        name: body.name.trim(),
        category: body.category || 'stem',
        ageGroup: body.ageGroup || '6-8',
        ageLabel: body.ageLabel || 'All Ages',
        price: parseFloat(body.price) || 19.99,
        originalPrice: body.originalPrice ? parseFloat(body.originalPrice) : parseFloat(body.price) * 1.25,
        rating: body.rating ? parseFloat(body.rating) : 5.0,
        reviewsCount: body.reviewsCount || 0,
        badge: body.badge || 'New Arrival ✨',
        isEco: !!body.isEco,
        isStem: !!body.isStem,
        inStock: body.inStock !== false,
        stockCount: parseInt(body.stockCount) || 20,
        image: body.image || 'https://images.unsplash.com/photo-1596461404969-9ae70f2830c1?auto=format&fit=crop&w=800&q=80',
        gallery: body.gallery && body.gallery.length > 0 ? body.gallery : [body.image || 'https://images.unsplash.com/photo-1596461404969-9ae70f2830c1?auto=format&fit=crop&w=800&q=80'],
        description: body.description || '',
        benefits: Array.isArray(body.benefits) ? body.benefits : (body.benefits ? body.benefits.split(',').map(s => s.trim()) : ['Creativity', 'Fine Motor Skills']),
        safety: Array.isArray(body.safety) ? body.safety : (body.safety ? body.safety.split(',').map(s => s.trim()) : ['100% Non-Toxic', 'ASTM F963 Certified']),
        dimensions: body.dimensions || 'Standard',
        material: body.material || 'Eco-friendly Plastic & Wood'
      };
      db.products.unshift(newProduct);
      writeDB(db);
      return sendJson(res, 201, { success: true, product: newProduct });
    }

    if (pathname.match(/^\/api\/products\/([^\/]+)$/) && method === 'PUT') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const id = pathname.split('/')[3];
      const body = await parseBody(req);
      const db = readDB();
      const index = db.products.findIndex(p => p.id === id);
      if (index === -1) return sendJson(res, 404, { success: false, error: 'Product not found' });

      db.products[index] = {
        ...db.products[index],
        ...body,
        id, // keep immutable id
        price: body.price !== undefined ? parseFloat(body.price) : db.products[index].price,
        stockCount: body.stockCount !== undefined ? parseInt(body.stockCount) : db.products[index].stockCount
      };
      writeDB(db);
      return sendJson(res, 200, { success: true, product: db.products[index] });
    }

    if (pathname.match(/^\/api\/products\/([^\/]+)\/stock$/) && method === 'PATCH') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const id = pathname.split('/')[3];
      const body = await parseBody(req);
      const db = readDB();
      const product = db.products.find(p => p.id === id);
      if (!product) return sendJson(res, 404, { success: false, error: 'Product not found' });

      if (body.stockCount !== undefined) {
        product.stockCount = parseInt(body.stockCount);
        product.inStock = product.stockCount > 0;
      }
      if (body.inStock !== undefined) {
        product.inStock = !!body.inStock;
      }
      writeDB(db);
      return sendJson(res, 200, { success: true, product });
    }

    if (pathname.match(/^\/api\/products\/([^\/]+)$/) && method === 'DELETE') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const id = pathname.split('/')[3];
      const db = readDB();
      const initialLen = db.products.length;
      db.products = db.products.filter(p => p.id !== id);
      if (db.products.length === initialLen) return sendJson(res, 404, { success: false, error: 'Product not found' });
      writeDB(db);
      return sendJson(res, 200, { success: true, message: 'Product deleted' });
    }

    // --- 3. ORDERS ROUTES ---
    if (pathname === '/api/orders' && method === 'GET') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const db = readDB();
      let orders = db.orders || [];
      const status = parsedUrl.searchParams.get('status');
      if (status && status !== 'all') {
        orders = orders.filter(o => o.status.toLowerCase() === status.toLowerCase());
      }
      return sendJson(res, 200, { success: true, count: orders.length, orders });
    }

    if (pathname === '/api/orders' && method === 'POST') {
      const body = await parseBody(req);
      const { customer, items, promoCode, paymentMethod, notes } = body;
      if (!customer || !items || !items.length) {
        return sendJson(res, 400, { success: false, error: 'Customer info and items are required' });
      }

      const db = readDB();
      const orderId = 'LP-' + Math.floor(100000 + Math.random() * 900000);
      
      // Calculate subtotals
      let subtotal = 0;
      const orderItems = [];

      for (const it of items) {
        const product = db.products.find(p => p.id === it.id);
        const itemPrice = product ? product.price : parseFloat(it.price || 0);
        const itemQty = parseInt(it.quantity || 1);
        subtotal += itemPrice * itemQty;

        // Decrease product stock count
        if (product) {
          product.stockCount = Math.max(0, (product.stockCount || 0) - itemQty);
          product.inStock = product.stockCount > 0;
        }

        orderItems.push({
          id: it.id,
          name: product ? product.name : (it.name || 'LumiPlay Toy'),
          price: itemPrice,
          quantity: itemQty,
          image: product ? product.image : (it.image || '')
        });
      }

      // Calculate discount & shipping
      let discount = 0;
      let freeShipping = subtotal >= (db.settings.freeShippingThreshold || 49);

      if (promoCode) {
        const promo = db.promos.find(p => p.code.toUpperCase() === promoCode.toUpperCase() && p.active);
        if (promo) {
          if (promo.type === 'percentage') discount = subtotal * promo.discount;
          else if (promo.type === 'fixed') discount = Math.min(subtotal, promo.discount);
          if (promo.freeShipping) freeShipping = true;
          promo.usageCount = (promo.usageCount || 0) + 1;
        }
      }

      const shipping = freeShipping ? 0 : (db.settings.defaultShippingRate || 5.99);
      const taxable = Math.max(0, subtotal - discount);
      const tax = taxable * (db.settings.taxRate || 0.07);
      const total = taxable + shipping + tax;

      const newOrder = {
        id: orderId,
        createdAt: new Date().toISOString(),
        customer: {
          firstName: customer.firstName || 'Customer',
          lastName: customer.lastName || '',
          email: customer.email || 'customer@example.com',
          phone: customer.phone || '',
          address: customer.address || '',
          city: customer.city || '',
          stateZip: customer.stateZip || ''
        },
        items: orderItems,
        subtotal: parseFloat(subtotal.toFixed(2)),
        promoCode: promoCode || null,
        discount: parseFloat(discount.toFixed(2)),
        shipping: parseFloat(shipping.toFixed(2)),
        tax: parseFloat(tax.toFixed(2)),
        total: parseFloat(total.toFixed(2)),
        status: 'Pending',
        paymentMethod: paymentMethod || 'Credit Card',
        notes: notes || 'Standard Order'
      };

      db.orders.unshift(newOrder);
      writeDB(db);

      return sendJson(res, 201, { success: true, order: newOrder });
    }

    if (pathname.match(/^\/api\/orders\/([^\/]+)$/) && method === 'GET') {
      const id = pathname.split('/')[3];
      const db = readDB();
      const order = (db.orders || []).find(o => o.id === id);
      if (!order) return sendJson(res, 404, { success: false, error: 'Order not found' });
      return sendJson(res, 200, { success: true, order });
    }

    if (pathname.match(/^\/api\/orders\/([^\/]+)\/status$/) && method === 'PATCH') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const id = pathname.split('/')[3];
      const body = await parseBody(req);
      const db = readDB();
      const order = db.orders.find(o => o.id === id);
      if (!order) return sendJson(res, 404, { success: false, error: 'Order not found' });

      if (body.status) {
        order.status = body.status;
      }
      if (body.notes) {
        order.notes = body.notes;
      }
      writeDB(db);
      return sendJson(res, 200, { success: true, order });
    }

    if (pathname.match(/^\/api\/orders\/([^\/]+)$/) && method === 'DELETE') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const id = pathname.split('/')[3];
      const db = readDB();
      db.orders = db.orders.filter(o => o.id !== id);
      writeDB(db);
      return sendJson(res, 200, { success: true, message: 'Order deleted' });
    }

    // --- 4. PROMOS ROUTES ---
    if (pathname === '/api/promos' && method === 'GET') {
      const db = readDB();
      return sendJson(res, 200, { success: true, promos: db.promos || [] });
    }

    if (pathname === '/api/promos/validate' && method === 'POST') {
      const body = await parseBody(req);
      const code = (body.code || '').toUpperCase().trim();
      const db = readDB();
      const promo = (db.promos || []).find(p => p.code.toUpperCase() === code && p.active);
      if (!promo) return sendJson(res, 404, { success: false, error: 'Invalid or expired promo code' });
      return sendJson(res, 200, { success: true, promo });
    }

    if (pathname === '/api/promos' && method === 'POST') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const body = await parseBody(req);
      if (!body.code) return sendJson(res, 400, { success: false, error: 'Promo code required' });

      const db = readDB();
      const newPromo = {
        code: body.code.toUpperCase().trim(),
        discount: parseFloat(body.discount) || 0.10,
        type: body.type || 'percentage',
        label: body.label || `${Math.round((parseFloat(body.discount) || 0.1) * 100)}% OFF Special`,
        freeShipping: !!body.freeShipping,
        active: body.active !== false,
        usageCount: 0
      };
      // Replace or add
      db.promos = (db.promos || []).filter(p => p.code !== newPromo.code);
      db.promos.push(newPromo);
      writeDB(db);
      return sendJson(res, 201, { success: true, promo: newPromo });
    }

    if (pathname.match(/^\/api\/promos\/([^\/]+)$/) && method === 'DELETE') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const code = pathname.split('/')[3].toUpperCase();
      const db = readDB();
      db.promos = (db.promos || []).filter(p => p.code !== code);
      writeDB(db);
      return sendJson(res, 200, { success: true, message: 'Promo removed' });
    }

    // --- 5. ANALYTICS ROUTE ---
    if (pathname === '/api/analytics' && method === 'GET') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const db = readDB();
      const orders = db.orders || [];
      const products = db.products || [];

      let totalRevenue = 0;
      let deliveredCount = 0;
      let pendingCount = 0;
      let processingCount = 0;
      let cancelledCount = 0;

      orders.forEach(o => {
        if (o.status !== 'Cancelled') totalRevenue += o.total;
        const st = (o.status || '').toLowerCase();
        if (st === 'delivered') deliveredCount++;
        else if (st === 'pending') pendingCount++;
        else if (st === 'processing') processingCount++;
        else if (st === 'cancelled') cancelledCount++;
      });

      const lowStockProducts = products.filter(p => p.stockCount <= 10);
      const avgOrderValue = orders.length ? (totalRevenue / (orders.length - cancelledCount || 1)) : 0;

      return sendJson(res, 200, {
        success: true,
        metrics: {
          totalRevenue: parseFloat(totalRevenue.toFixed(2)),
          totalOrders: orders.length,
          avgOrderValue: parseFloat(avgOrderValue.toFixed(2)),
          totalProducts: products.length,
          lowStockCount: lowStockProducts.length,
          statusBreakdown: {
            pending: pendingCount,
            processing: processingCount,
            delivered: deliveredCount,
            cancelled: cancelledCount
          }
        },
        lowStockProducts: lowStockProducts.slice(0, 5),
        recentOrders: orders.slice(0, 5)
      });
    }

    // --- 6. SETTINGS ROUTE ---
    if (pathname === '/api/settings' && method === 'GET') {
      const db = readDB();
      return sendJson(res, 200, { success: true, settings: db.settings || {} });
    }

    if (pathname === '/api/settings' && method === 'PUT') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const body = await parseBody(req);
      const db = readDB();
      db.settings = { ...db.settings, ...body };
      writeDB(db);
      return sendJson(res, 200, { success: true, settings: db.settings });
    }

    // --- 7. REVIEWS & INQUIRIES ---
    if (pathname === '/api/reviews' && method === 'GET') {
      const db = readDB();
      return sendJson(res, 200, { success: true, reviews: db.reviews || [] });
    }

    if (pathname === '/api/reviews' && method === 'POST') {
      const body = await parseBody(req);
      const db = readDB();
      const newReview = {
        id: 'rev-' + Date.now(),
        author: body.author || 'Toy Enthusiast',
        badge: 'Verified Parent',
        avatar: 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&w=120&q=80',
        rating: parseInt(body.rating) || 5,
        product: body.product || 'LumiPlay Toys',
        text: body.text || 'My children absolutely adore this toy!',
        date: 'Just now',
        status: 'approved'
      };
      db.reviews.unshift(newReview);
      writeDB(db);
      return sendJson(res, 201, { success: true, review: newReview });
    }

    if (pathname === '/api/inquiries' && method === 'GET') {
      const session = verifyToken(req);
      if (!session) return sendJson(res, 401, { success: false, error: 'Admin authorization required' });
      const db = readDB();
      return sendJson(res, 200, { success: true, inquiries: db.inquiries || [] });
    }

    if (pathname === '/api/inquiries' && method === 'POST') {
      const body = await parseBody(req);
      const db = readDB();
      const newInquiry = {
        id: 'inq-' + Date.now(),
        createdAt: new Date().toISOString(),
        name: body.name || 'Website Visitor',
        email: body.email || 'visitor@example.com',
        subject: body.subject || 'Store Inquiry',
        message: body.message || '',
        status: 'unread'
      };
      db.inquiries = db.inquiries || [];
      db.inquiries.unshift(newInquiry);
      writeDB(db);
      return sendJson(res, 201, { success: true, inquiry: newInquiry });
    }

    // 404 for unknown API routes
    return sendJson(res, 404, { success: false, error: 'Endpoint not found' });
  }

  // ================= STATIC FILE SERVER =================
  let reqPath = pathname;
  if (reqPath === '/' || reqPath === '') reqPath = '/index.html';
  else if (reqPath === '/admin') reqPath = '/admin.html';

  const filePath = path.join(PUBLIC_DIR, reqPath);
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';

  fs.readFile(filePath, (err, content) => {
    if (err) {
      if (err.code === 'ENOENT') {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('404 Not Found');
      } else {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`500 Server Error: ${err.code}`);
      }
    } else {
      res.writeHead(200, {
        'Content-Type': contentType,
        'Cache-Control': 'no-cache'
      });
      res.end(content);
    }
  });
});

server.listen(PORT, () => {
  console.log(`\n======================================================`);
  console.log(`🎉 LumiPlay Toys Backend Server running at: http://localhost:${PORT}`);
  console.log(`🧸 Storefront:       http://localhost:${PORT}/index.html`);
  console.log(`🔐 Admin Portal:     http://localhost:${PORT}/admin.html`);
  console.log(`⚡ REST API Root:    http://localhost:${PORT}/api/`);
  console.log(`======================================================\n`);
});
