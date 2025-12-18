import { Request, Response } from "express";
import z from "zod";
import jwt from "jsonwebtoken";

import { registerSchema } from "./auth.schema";
import { User } from "../models/user.model";
import { hashedPassword } from "../lib/password-hash";
import { sendEmail } from "../lib/email";

function getAppUrl() {
  return process.env.APP_URL || `http://localhost:${process.env.Port}`;
}

export async function registerHandler(req: Request, res: Response) {
  try {
    const result = registerSchema.safeParse(req.body);

    if (!result.success) {
      const { formErrors, fieldErrors } = z.flattenError(result.error);

      return res.status(400).json({
        message: "Invalid data!",
        formErrors,
        fieldErrors,
      });
    }

    const { name, email, password } = result.data;
    const normalizedEmail = email.toLowerCase().trim();

    const existingUser = await User.findOne({ email: normalizedEmail });
    if (existingUser) {
      return res.status(409).json({
        message: "Email already in use",
      });
    }

    const passwordHash = await hashedPassword(password);

    const newlyCreatedUser = await User.create({
      email: normalizedEmail,
      name,
      passwordHash,
      role: "user",
      isEmailedVerified: false,
      twoFactorEnabled: false,
    });

    // email verification
    const verifyToken = jwt.sign(
      { sub: newlyCreatedUser.id },
      process.env.JWT_ACCESS_SECRET!,
      { expiresIn: "1d" },
    );

    const verifyUrl = `${getAppUrl}/auth/verify-email?token=${verifyToken}`;

    await sendEmail(
      newlyCreatedUser.email,
      "Verify email",
      `<p>Please verify your email by clicking this link:</p>
       <p><a href="${verifyUrl}">${verifyUrl}</a></p>
      `,
    );

    return res.status(201).json({
      message: "User registered",
      user: {
        id: newlyCreatedUser.id,
        email: newlyCreatedUser.email,
        role: newlyCreatedUser.role,
        isEmailVerified: newlyCreatedUser.isEmailedVerified,
      },
    });
  } catch (err) {
    console.log(err);

    return res.status(500).json({
      message: "Internal server error",
    });
  }
}
