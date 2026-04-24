// public/js/api.js
const API_URL = 'http://localhost:3000/api';

let authSubscribers = [];
let isRefreshing = false;

// Функция обновления токенов
async function refreshToken() {
    const refreshToken = localStorage.getItem('refreshToken');
    if (!refreshToken) return null;

    try {
        const response = await fetch(`${API_URL}/auth/refresh`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ refreshToken })
        });

        if (!response.ok) throw new Error('Refresh failed');

        const data = await response.json();
        localStorage.setItem('accessToken', data.accessToken);
        localStorage.setItem('refreshToken', data.refreshToken);

        return data.accessToken;
    } catch (error) {
        localStorage.removeItem('accessToken');
        localStorage.removeItem('refreshToken');
        window.location.href = '/login.html';
        return null;
    }
}

// Основной запрос с автоматическим обновлением токена
async function apiRequest(url, options = {}) {
    let accessToken = localStorage.getItem('accessToken');

    const makeRequest = async (token) => {
        const headers = {
            'Content-Type': 'application/json',
            ...options.headers
        };

        if (token) {
            headers['Authorization'] = `Bearer ${token}`;
        }

        const response = await fetch(`${API_URL}${url}`, {
            ...options,
            headers
        });

        if (response.status === 401 && token) {
            if (!isRefreshing) {
                isRefreshing = true;
                const newToken = await refreshToken();
                isRefreshing = false;

                if (newToken) {
                    authSubscribers.forEach(cb => cb(newToken));
                    authSubscribers = [];
                    return makeRequest(newToken);
                }
            } else {
                return new Promise((resolve) => {
                    authSubscribers.push((newToken) => {
                        resolve(makeRequest(newToken));
                    });
                });
            }
        }

        return response;
    };

    return makeRequest(accessToken);
}