const jwt = require('jsonwebtoken');

/**
 * Generate access token (short-lived)
 * @param {Object} payload - Token payload
 * @returns {string} JWT token
 */
const generateAccessToken = (payload) => {
  if (!process.env.JWT_SECRET) {
    throw new Error('JWT_SECRET environment variable is required');
  }
  
  return jwt.sign(
    payload, 
    process.env.JWT_SECRET, 
    { 
      expiresIn: process.env.JWT_EXPIRES_IN || '15m',
      issuer: 'auth-service',
      audience: 'auth-service-users'
    }
  );
};

/**
 * Generate refresh token (long-lived)
 * @param {Object} payload - Token payload
 * @returns {string} JWT refresh token
 */
const generateRefreshToken = (payload) => {
  const refreshSecret = process.env.JWT_REFRESH_SECRET || process.env.JWT_SECRET;
  
  if (!refreshSecret) {
    throw new Error('JWT_REFRESH_SECRET or JWT_SECRET environment variable is required');
  }
  
  return jwt.sign(
    payload, 
    refreshSecret, 
    { 
      expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
      issuer: 'auth-service',
      audience: 'auth-service-users'
    }
  );
};

/**
 * Generate token (legacy function for backward compatibility)
 * @param {Object} payload - Token payload
 * @returns {string} JWT token
 */
const generateToken = (payload) => {
  return generateAccessToken(payload);
};

/**
 * Verify access token
 * @param {string} token - JWT token to verify
 * @param {string} secret - Optional secret (uses JWT_SECRET by default)
 * @returns {Object} Decoded token payload
 */
const verifyToken = (token, secret = null) => {
  const tokenSecret = secret || process.env.JWT_SECRET;
  
  if (!tokenSecret) {
    throw new Error('JWT_SECRET environment variable is required');
  }
  
  try {
    return jwt.verify(token, tokenSecret, {
      issuer: 'auth-service',
      audience: 'auth-service-users'
    });
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      throw new Error('Token has expired');
    } else if (error.name === 'JsonWebTokenError') {
      throw new Error('Invalid token');
    } else {
      throw error;
    }
  }
};

/**
 * Verify refresh token
 * @param {string} token - Refresh token to verify
 * @returns {Object} Decoded token payload
 */
const verifyRefreshToken = (token) => {
  const refreshSecret = process.env.JWT_REFRESH_SECRET || process.env.JWT_SECRET;
  
  if (!refreshSecret) {
    throw new Error('JWT_REFRESH_SECRET or JWT_SECRET environment variable is required');
  }
  
  try {
    return jwt.verify(token, refreshSecret, {
      issuer: 'auth-service',
      audience: 'auth-service-users'
    });
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      throw new Error('Refresh token has expired');
    } else if (error.name === 'JsonWebTokenError') {
      throw new Error('Invalid refresh token');
    } else {
      throw error;
    }
  }
};

/**
 * Decode token without verification (for debugging)
 * @param {string} token - JWT token to decode
 * @returns {Object} Decoded token payload
 */
const decodeToken = (token) => {
  return jwt.decode(token, { complete: true });
};

/**
 * Check if token is expired
 * @param {string} token - JWT token to check
 * @returns {boolean} True if expired
 */
const isTokenExpired = (token) => {
  try {
    const decoded = jwt.decode(token);
    if (!decoded || !decoded.exp) return true;
    
    const currentTime = Math.floor(Date.now() / 1000);
    return decoded.exp < currentTime;
  } catch (error) {
    return true;
  }
};

/**
 * Get token expiration time
 * @param {string} token - JWT token
 * @returns {Date|null} Expiration date or null if invalid
 */
const getTokenExpiration = (token) => {
  try {
    const decoded = jwt.decode(token);
    if (!decoded || !decoded.exp) return null;
    
    return new Date(decoded.exp * 1000);
  } catch (error) {
    return null;
  }
};

/**
 * Generate password reset token
 * @param {Object} payload - Token payload
 * @returns {string} Password reset token
 */
const generatePasswordResetToken = (payload) => {
  return jwt.sign(
    payload,
    process.env.JWT_SECRET + payload.userId, // Include userId in secret for extra security
    { 
      expiresIn: '1h',
      issuer: 'auth-service',
      subject: 'password-reset'
    }
  );
};

/**
 * Verify password reset token
 * @param {string} token - Password reset token
 * @param {string} userId - User ID to verify against
 * @returns {Object} Decoded token payload
 */
const verifyPasswordResetToken = (token, userId) => {
  try {
    return jwt.verify(
      token,
      process.env.JWT_SECRET + userId,
      {
        issuer: 'auth-service',
        subject: 'password-reset'
      }
    );
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      throw new Error('Password reset token has expired');
    } else if (error.name === 'JsonWebTokenError') {
      throw new Error('Invalid password reset token');
    } else {
      throw error;
    }
  }
};

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  generateToken, // For backward compatibility
  verifyToken,
  verifyRefreshToken,
  decodeToken,
  isTokenExpired,
  getTokenExpiration,
  generatePasswordResetToken,
  verifyPasswordResetToken
};