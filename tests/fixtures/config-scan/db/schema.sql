-- Passwords are hashed in the database.
CREATE TABLE users (password CHAR(32));
SELECT md5(password) FROM users;
