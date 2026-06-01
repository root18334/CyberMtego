-- Database Initialization Script for Phishing Training Platform
-- This script creates the database and sets up proper permissions

-- Create database if it doesn't exist
CREATE DATABASE IF NOT EXISTS phishing_training CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- Use the database
USE phishing_training;

-- Grant privileges (adjust user/password as needed)
-- Note: In production, use more restrictive permissions
GRANT ALL PRIVILEGES ON phishing_training.* TO 'Phsh'@'%';
FLUSH PRIVILEGES;

-- Create indexes for better performance
-- These will be created by the Python module, but including here for reference

-- Users table indexes
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_department ON users(department);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

-- Simulations table indexes
CREATE INDEX IF NOT EXISTS idx_simulations_user_id ON simulations(user_id);
CREATE INDEX IF NOT EXISTS idx_simulations_sent_at ON simulations(sent_at);
CREATE INDEX IF NOT EXISTS idx_simulations_clicked ON simulations(clicked_link);

-- Responses table indexes
CREATE INDEX IF NOT EXISTS idx_responses_sim_id ON responses(sim_id);
CREATE INDEX IF NOT EXISTS idx_responses_action_time ON responses(action_time);
CREATE INDEX IF NOT EXISTS idx_responses_action_type ON responses(action_type);

-- Audit logs table indexes
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);

-- Training completions indexes
CREATE INDEX IF NOT EXISTS idx_training_completions_user_id ON training_completions(user_id);
CREATE INDEX IF NOT EXISTS idx_training_completions_module_id ON training_completions(module_id);
CREATE INDEX IF NOT EXISTS idx_training_completions_completed_at ON training_completions(completed_at);

-- Show success message
SELECT 'Database initialized successfully!' AS Status;