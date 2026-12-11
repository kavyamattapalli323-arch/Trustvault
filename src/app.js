'use strict';

const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const env = require('./config/env');
const db = require('./db/pool');

const app = express();

app.disable('x-powered-by');
app.use(helmet());
app.use(express.urlencoded({ extended: false }));

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.get('/', (req, res) => {
  res.render('home', { title: 'TrustVault' });
});

app.get('/health', async (req, res, next) => {
  try {
    await db.query('SELECT 1');
    res.status(200).json({ status: 'ok' });
  } catch (err) {
    next(err);
  }
});

app.use((req, res) => {
  res.status(404).render('error', {
    title: 'Not Found',
    status: 404,
    message: 'The requested page could not be found.',
  });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err);
  const status = Number.isInteger(err.status) ? err.status : 500;
  res.status(status).render('error', {
    title: 'Error',
    status,
    message: env.isProduction
      ? 'An unexpected error occurred.'
      : err.message || 'An unexpected error occurred.',
  });
});

module.exports = app;
