import { Request, Response, NextFunction } from 'express';
import { StatusCodes } from 'http-status-codes';
import Delivery, { DeliveryStatus } from '../models/Delivery';
import auditService from '../services/auditService';
import { hashQrToken } from '../utils/qrToken';
import deliveryQrService from '../services/deliveryQrService';
import AppError from '../utils/AppError';
import { sendSuccess } from '../utils/responseWrapper';
import { driverHandoffService } from '../services/driverHandoffService';
import type { IUser } from '../interfaces/IUser';

function currentUser(req: Request): IUser {
  const user = (req as Request & { user?: IUser }).user;
  if (!user) {
    throw new AppError('Authentication required.', StatusCodes.UNAUTHORIZED);
  }
  return user;
}

/**
 * POST /api/v1/deliveries/:id/handoff/confirm
 *
 * The assigned driver confirms the handoff with the validated location and
 * capture timestamp. Stored with the delivery/proof record and bound into
 * the completion attestation (see driverHandoffService).
 */
export async function confirmDriverHandoff(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const user = currentUser(req);
    const { delivery, ...view } = await driverHandoffService.captureHandoffConfirmation({
      deliveryId: req.params.id,
      driverId: user._id.toString(),
      role: user.role,
      latitude: req.body?.latitude,
      longitude: req.body?.longitude,
      accuracyMeters: req.body?.accuracyMeters,
      capturedAt: req.body?.capturedAt,
    });
    sendSuccess(
      res,
      { deliveryId: String(delivery._id), ...view },
      'Handoff confirmed',
      StatusCodes.CREATED,
    );
  } catch (error) {
    next(error);
  }
}

/**
 * GET /api/v1/deliveries/:id/handoff/confirmation
 *
 * Participants (and admins) read the handoff confirmation, completion
 * payload and attestation hash. `onChain.status` stays 'not_submitted'
 * until a real on-chain submission exists.
 */
export async function getDriverHandoffConfirmation(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const user = currentUser(req);
    const view = await driverHandoffService.getHandoffConfirmation(req.params.id, {
      id: user._id.toString(),
      role: user.role,
    });
    sendSuccess(res, view, 'Handoff confirmation retrieved successfully', StatusCodes.OK);
  } catch (error) {
    next(error);
  }
}

export async function verifyHandoffQr(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const token = typeof req.body?.token === 'string' ? req.body.token : '';
  const deliveryId = req.params.id;
  const device = String(req.headers['user-agent'] ?? '').slice(0, 512);
  const ip = req.ip?.slice(0, 64);

  let outcome: 'verified' | 'invalid' | 'expired' | 'reused' = 'invalid';
  try {
    // #377: verify + atomically claim the token nonce (one-time use).
    // Reuse/revocation is rejected and audit-logged inside the service.
    const decoded = await deliveryQrService.claimHandoffToken(token, deliveryId, { device, ip });

    const delivery = await Delivery.findOneAndUpdate(
      {
        _id: deliveryId,
        status: DeliveryStatus.IN_PROGRESS,
        handoffTokenHash: hashQrToken(token),
        handoffTokenExpiresAt: { $gt: new Date() },
        handoffTokenUsedAt: { $exists: false },
      },
      { $set: { handoffTokenUsedAt: new Date() } },
      { new: true },
    ).lean();

    if (!delivery) {
      outcome = 'reused';
      await auditService.recordHandoffScan({
        deliveryId,
        token: hashQrToken(token),
        outcome,
        device,
        ip,
      });
      await auditService.flushHandoffScans();
      throw new AppError('QR token is expired or already used', StatusCodes.CONFLICT);
    }

    await auditService.recordHandoffScan({
      deliveryId,
      token: hashQrToken(token),
      outcome: 'verified',
      device,
      ip,
    });
    await auditService.flushHandoffScans();
    sendSuccess(
      res,
      { verified: true, deliveryId, expiresAt: decoded.expiresAt },
      'Handoff verified',
      StatusCodes.OK,
    );
  } catch (error) {
    next(error);
  }
}
