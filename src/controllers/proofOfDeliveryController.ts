import { Request, Response, NextFunction } from 'express';
import { StatusCodes } from 'http-status-codes';
import { proofOfDeliveryService } from '../services/proofOfDeliveryService';
import { driverHandoffService } from '../services/driverHandoffService';
import type { IUser } from '../interfaces/IUser';
import AppError from '../utils/AppError';
import { sendSuccess } from '../utils/responseWrapper';

/**
 * POST /api/v1/deliveries/:id/proof-of-delivery
 *
 * Uploads the image a driver captures as evidence of completion. This does
 * not itself mark the delivery completed — it unblocks the completion and
 * escrow-release transitions, which each check for this record separately.
 */
export const uploadProofOfDeliveryHandler = async (
  req: Request<{ id: string }>,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  try {
    const currentUser = (req as Request & { user?: IUser }).user;
    if (!currentUser) {
      throw new AppError('Authentication required.', StatusCodes.UNAUTHORIZED);
    }

    const file = (req as Request & { file?: Express.Multer.File }).file;
    if (!file) {
      throw new AppError('A "file" is required.', StatusCodes.BAD_REQUEST);
    }

    const delivery = await proofOfDeliveryService.uploadProofOfDelivery({
      deliveryId: req.params.id,
      uploadedBy: currentUser._id.toString(),
      originalName: file.originalname,
      mimeType: file.mimetype,
      buffer: file.buffer,
      sizeBytes: file.size,
      latitude: req.body?.latitude === undefined ? undefined : Number(req.body.latitude),
      longitude: req.body?.longitude === undefined ? undefined : Number(req.body.longitude),
    });

    sendSuccess(res, { delivery }, 'Proof of delivery uploaded successfully.', StatusCodes.CREATED);
  } catch (error) {
    next(error);
  }
};

/**
 * GET /api/v1/deliveries/:id/proof-of-delivery
 *
 * Returns the proof-of-delivery record for a delivery, or `null` if none
 * has been uploaded yet, together with the driver handoff confirmation and
 * the completion payload/attestation hash it is bound into. Restricted to
 * the delivery's participants (and admins).
 */
export const getProofOfDeliveryHandler = async (
  req: Request<{ id: string }>,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  try {
    const currentUser = (req as Request & { user?: IUser }).user;
    if (!currentUser) {
      throw new AppError('Authentication required.', StatusCodes.UNAUTHORIZED);
    }
    const requester = { id: currentUser._id.toString(), role: currentUser.role };
    const proofOfDelivery = await proofOfDeliveryService.getProofOfDelivery(
      req.params.id,
      requester,
    );
    const handoff = await driverHandoffService.getHandoffConfirmation(req.params.id, requester);
    sendSuccess(
      res,
      { proofOfDelivery, ...handoff },
      'Proof of delivery retrieved successfully',
      StatusCodes.OK,
    );
  } catch (error) {
    next(error);
  }
};
