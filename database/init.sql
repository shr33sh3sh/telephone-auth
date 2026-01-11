-- File: database/init.sql
-- Initialize the phone directory database

-- Drop existing tables for clean setup
DROP TABLE IF EXISTS contacts CASCADE;
DROP TABLE IF EXISTS users CASCADE;

-- Create contacts table
CREATE TABLE contacts (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    phone VARCHAR(20) NOT NULL UNIQUE,
    address TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes
CREATE INDEX idx_contacts_name ON contacts(name);
CREATE INDEX idx_contacts_phone ON contacts(phone);

-- Sample data
INSERT INTO contacts (name, phone, address) VALUES
    ('John Doe', '+1-555-0101', '123 Main St, New York, NY 10001'),
    ('Jane Smith', '+1-555-0102', '456 Oak Ave, Los Angeles, CA 90001'),
    ('Bob Johnson', '+1-555-0103', '789 Pine Rd, Chicago, IL 60601'),
    ('Alice Williams', '+1-555-0104', '321 Elm St, Houston, TX 77001'),
    ('Charlie Brown', '+1-555-0105', '654 Maple Dr, Phoenix, AZ 85001'),
    ('David Lee', '+1-555-0106', '987 Cedar Ln, Philadelphia, PA 19101'),
    ('Emma Davis', '+1-555-0107', '147 Birch Ct, San Antonio, TX 78201'),
    ('Frank Miller', '+1-555-0108', '258 Spruce Way, San Diego, CA 92101'),
    ('Grace Wilson', '+1-555-0109', '369 Willow Pl, Dallas, TX 75201'),
    ('Henry Taylor', '+1-555-0110', '741 Ash Blvd, San Jose, CA 95101');

-- updated_at trigger
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

CREATE TRIGGER update_contacts_updated_at 
    BEFORE UPDATE ON contacts 
    FOR EACH ROW 
    EXECUTE FUNCTION update_updated_at_column();

-- Create users table
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(80) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Pre-create admin user (username: admin, password: admin123)
-- Fresh scrypt hash generated with Werkzeug's generate_password_hash('admin123')
INSERT INTO users (username, password_hash)
VALUES (
    'admin',
    'scrypt:32768:8:1$1DN9IYTJLHNrTCbU$d68f24451e8f0bf64505f06368dc8468c03366ee664624e9c8c911241c43f3569d5002389d7c3115b2597d4c439bd5b1e4204d6da0772fdb9dd2a96305ee7856'
)
ON CONFLICT (username) DO NOTHING;

-- Permissions
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO postgres;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO postgres;

-- Success message (visible in db logs)
\echo 'Database initialized successfully! Admin user created (username: admin, password: admin123)'

-- File: database/add_secrets.sql
-- Add secrets management table

-- Create secrets table
CREATE TABLE IF NOT EXISTS secrets (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title VARCHAR(200) NOT NULL,
    category VARCHAR(50) DEFAULT 'general',
    username VARCHAR(200),
    password_encrypted TEXT,
    api_key_encrypted TEXT,
    notes_encrypted TEXT,
    url VARCHAR(500),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Indexes for better performance
CREATE INDEX idx_secrets_user_id ON secrets(user_id);
CREATE INDEX idx_secrets_category ON secrets(category);
CREATE INDEX idx_secrets_title ON secrets(title);

-- Updated_at trigger for secrets
CREATE TRIGGER update_secrets_updated_at 
    BEFORE UPDATE ON secrets 
    FOR EACH ROW 
    EXECUTE FUNCTION update_updated_at_column();

-- Grant permissions
GRANT ALL PRIVILEGES ON secrets TO postgres;
GRANT ALL PRIVILEGES ON SEQUENCE secrets_id_seq TO postgres;

\echo 'Secrets table created successfully!'