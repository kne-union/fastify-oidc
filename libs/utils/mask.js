const maskPhone = phone => {
  const value = String(phone);
  return value.length > 7 ? `${value.slice(0, 3)}****${value.slice(-4)}` : `****${value.slice(-2)}`;
};

const maskEmail = email => {
  const value = String(email);
  const at = value.indexOf('@');
  if (at <= 0) {
    return '***';
  }
  return `${value.slice(0, 1)}***${value.slice(at)}`;
};

module.exports = { maskPhone, maskEmail };
