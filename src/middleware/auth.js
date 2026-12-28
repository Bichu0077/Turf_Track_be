import { getUserFromAuthHeader, getSuperadminProblem } from '../services/authService.js';
import { asyncHandler } from './asyncHandler.js';

/**
 * Authentication middleware
 */
export function auth(requiredRole) {
  return asyncHandler(async (req, res, next) => {
    const result = await getUserFromAuthHeader(req);
    if (result.error) return res.status(result.status).json({ message: result.error });
    req.user = result.user;
    req.token = result.token;

    if (requiredRole === 'superadmin') {
      if (req.user.role !== 'superadmin') {
        return res.status(403).json({ message: 'Forbidden - Super Admin access required' });
      }
      const problem = await getSuperadminProblem(req.user.id);
      if (problem) return res.status(403).json({ message: problem });
    } else if (requiredRole && req.user.role !== requiredRole) {
      const superadminAsAdmin = requiredRole === 'admin' && req.user.role === 'superadmin';
      if (!superadminAsAdmin) return res.status(403).json({ message: 'Forbidden' });
    }

    next();
  });
}
