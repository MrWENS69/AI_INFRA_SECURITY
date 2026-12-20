#!/usr/bin/env python3
"""
Example of RL training with Stable-Baselines3 on the security environment.
Requires: uv sync --extra rl (stable-baselines3, gymnasium)
"""
from stable_baselines3 import PPO
from security_env import CloudSecurityEnv

def main():
    env = CloudSecurityEnv()

    model = PPO("MlpPolicy", env, verbose=1)
    model.learn(total_timesteps=10_000)

    model.save("models/security_ppo")
    print("Model saved.")

if __name__ == "__main__":
    main()
