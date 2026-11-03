import userModel from "../src/models/user.model.js";
import bcrypt from "bcrypt";

export async function register(req, res) {
  const { username, email, password } = req.body;

  try {
    const newUser = new userModel({ username, email, password });

    const isAuthenticated = await userModel.findOne({
      $or: [{ username }, { email }],
    });

    if (isAuthenticated) {
      return res.status(400).json({ message: "User already exists" });
    }

    const saltRounds = 10;

    const hashedPassword = await bcrypt.hash(password, saltRounds);

    newUser.password = hashedPassword;

    await newUser.save();

    res.status(201).json({ message: "User registered successfully" });
  } catch (error) {
    res
      .status(500)
      .json({ message: "Error registering user", error: error.message });
  }
}
