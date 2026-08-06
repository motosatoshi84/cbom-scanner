const crypto = require('crypto');

function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

function encryptAES(key, iv, data) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  return cipher.update(data);
}
