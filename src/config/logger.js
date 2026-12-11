'use strict';

const env = require('./env');

function redactSensitiveText(text) {
  return String(text || 'Unexpected error')
    .replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[REDACTED_DATABASE_URL]')
    .replace(/(password|secret|token|cookie|sid)=([^\s;&]+)/gi, '$1=[REDACTED]');
}

function logError(context, err) {
  const safeMessage = err && err.message ? redactSensitiveText(err.message) : 'Unknown error';
  const code = err && err.code ? String(err.code) : undefined;

  if (env.isProduction) {
    console.error(
      JSON.stringify({
        level: 'error',
        context,
        code,
        message: safeMessage,
      })
    );
    return;
  }

  console.error(`[${context}]`, code ? `(${code})` : '', safeMessage);
}

module.exports = {
  redactSensitiveText,
  logError,
};
