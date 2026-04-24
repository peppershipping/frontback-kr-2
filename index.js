const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { nanoid } = require('nanoid');

const app = express();
const PORT = 3000;

const ACCESS_SECRET = process.env.ACCESS_SECRET || 'access_secret';
const REFRESH_SECRET = process.env.REFRESH_SECRET || 'refresh_secret';
const ACCESS_EXPIRES_IN = '1m';
const REFRESH_EXPIRES_IN = '7d';

app.use(express.json());
app.use(express.static('public'));

const users = [];
const refreshTokens = new Set();
let products = [];
const carts = {};

// ================= TOKENS =================
function generateAccessToken(user) {
    return jwt.sign(
        { sub: user.id, username: user.username, role: user.role },
        ACCESS_SECRET,
        { expiresIn: ACCESS_EXPIRES_IN }
    );
}

function generateRefreshToken(user) {
    return jwt.sign(
        { sub: user.id, username: user.username, role: user.role },
        REFRESH_SECRET,
        { expiresIn: REFRESH_EXPIRES_IN }
    );
}

// ================= MIDDLEWARE =================
function authMiddleware(req, res, next) {
    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(' ');

    if (scheme !== 'Bearer' || !token) {
        return res.status(401).json({ error: 'Missing or invalid Authorization header' });
    }

    try {
        const payload = jwt.verify(token, ACCESS_SECRET);
        req.user = payload;
        next();
    } catch {
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
}

function roleMiddleware(roles) {
    return (req, res, next) => {
        if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ error: 'Access denied' });
        }
        next();
    };
}

// ================= AUTH =================
app.post('/api/auth/register', async (req, res) => {
    const { username, age, password, role = 'user' } = req.body;

    const allowedRoles = ['user', 'seller', 'admin'];

    if (!allowedRoles.includes(role)) {
        return res.status(400).json({ error: 'Invalid role' });
    }
    
    const hashedPassword = await bcrypt.hash(password, 10);

    const user = {
        id: nanoid(),
        username,
        age: Number(age),
        role,
        hashedPassword
    };

    users.push(user);

    res.status(201).json({ id: user.id, username, age: user.age, role: user.role });
});

app.post('/api/auth/login', async (req, res) => {
    const { username, password } = req.body;

    const user = users.find(u => u.username === username);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const valid = await bcrypt.compare(password, user.hashedPassword);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);
    refreshTokens.add(refreshToken);

    res.json({ accessToken, refreshToken, role: user.role });
});

app.post('/api/auth/refresh', (req, res) => {
    const { refreshToken } = req.body;
    if (!refreshToken || !refreshTokens.has(refreshToken)) {
        return res.status(401).json({ error: 'Invalid refresh token' });
    }

    try {
        const payload = jwt.verify(refreshToken, REFRESH_SECRET);
        const user = users.find(u => u.id === payload.sub);
        if (!user) return res.status(401).json({ error: 'User not found' });

        refreshTokens.delete(refreshToken);

        const newAccess = generateAccessToken(user);
        const newRefresh = generateRefreshToken(user);
        refreshTokens.add(newRefresh);

        res.json({ accessToken: newAccess, refreshToken: newRefresh });
    } catch {
        return res.status(401).json({ error: 'Expired refresh token' });
    }
});

app.post('/api/auth/logout', (req, res) => {
    const { refreshToken } = req.body;
    refreshTokens.delete(refreshToken);
    res.json({ message: 'Logged out' });
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
    const user = users.find(u => u.id === req.user.sub);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const { hashedPassword, ...safeUser } = user;
    res.json(safeUser);
});

// ================= USERS (ADMIN) =================
app.get('/api/users', authMiddleware, roleMiddleware(['admin']), (req, res) => {
    res.json(users.map(({ hashedPassword, ...u }) => u));
});

app.get('/api/users/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
    const user = users.find(u => u.id === req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const { hashedPassword, ...safeUser } = user;
    res.json(safeUser);
});

app.put('/api/users/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
    const user = users.find(u => u.id === req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const { username, age, role } = req.body;

    if (username) user.username = username;
    if (age !== undefined) user.age = age;
    if (role && ['user', 'seller', 'admin'].includes(role)) user.role = role;

    const { hashedPassword, ...safeUser } = user;
    res.json(safeUser);
});

app.delete('/api/users/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
    const index = users.findIndex(u => u.id === req.params.id);
    if (index === -1) return res.status(404).json({ error: 'User not found' });

    users.splice(index, 1);
    res.json({ message: 'User deleted' });
});

// ================= PRODUCTS =================
app.get('/api/products', authMiddleware, (req, res) => {
    res.json(products);
});

app.get('/api/products/:id', authMiddleware, (req, res) => {
    const product = products.find(p => p.id === req.params.id);
    if (!product) return res.status(404).json({ error: 'Product not found' });
    res.json(product);
});

app.post('/api/products', authMiddleware, roleMiddleware(['seller', 'admin']), (req, res) => {
    const { title, price, category = '', description = '' } = req.body;

    if (!title || typeof price !== 'number' || price <= 0) {
        return res.status(400).json({ error: 'Invalid product data' });
    }

    const product = {
        id: nanoid(),
        title,
        price,
        category,
        description,
        createdBy: req.user.sub
    };

    products.push(product);
    res.status(201).json(product);
});

app.put('/api/products/:id', authMiddleware, roleMiddleware(['seller', 'admin']), (req, res) => {
    const product = products.find(p => p.id === req.params.id);
    if (!product) return res.status(404).json({ error: 'Product not found' });

    if (req.user.role === 'seller' && product.createdBy !== req.user.sub) {
        return res.status(403).json({ error: 'Not your product' });
    }

    const { title, price, category, description } = req.body;

    if (title) product.title = title;
    if (price !== undefined && price > 0) product.price = price;
    if (category) product.category = category;
    if (description) product.description = description;

    res.json(product);
});

app.delete('/api/products/:id', authMiddleware, roleMiddleware(['admin']), (req, res) => {
    const index = products.findIndex(p => p.id === req.params.id);
    if (index === -1) return res.status(404).json({ error: 'Product not found' });

    products.splice(index, 1);
    res.json({ message: 'Product deleted' });
});

// ================= CART =================
app.post('/api/cart', authMiddleware, (req, res) => {
    const { productId, quantity = 1 } = req.body;
    const userId = req.user.sub;

    const product = products.find(p => p.id === productId);
    if (!product) return res.status(404).json({ error: 'Product not found' });

    if (!carts[userId]) carts[userId] = [];

    const existing = carts[userId].find(i => i.productId === productId);

    if (existing) {
        existing.quantity += quantity;
    } else {
        carts[userId].push({
            productId,
            title: product.title,
            price: product.price,
            quantity
        });
    }

    res.json(carts[userId]);
});

app.get('/api/cart', authMiddleware, (req, res) => {
    res.json(carts[req.user.sub] || []);
});

app.delete('/api/cart/:productId', authMiddleware, (req, res) => {
    const userId = req.user.sub;

    if (!carts[userId]) return res.json([]);

    carts[userId] = carts[userId].filter(i => i.productId !== req.params.productId);
    res.json(carts[userId]);
});

// ================= SERVER =================
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});
