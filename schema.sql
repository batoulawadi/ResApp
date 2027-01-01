CREATE TABLE users(id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(80) NOT NULL,
 email VARCHAR(120) NOT NULL UNIQUE, password VARCHAR(255) NOT NULL,
 role ENUM('student','tutor','admin') NOT NULL);
CREATE TABLE sessions(token CHAR(64) PRIMARY KEY, user_id INT NOT NULL, expires_at DATETIME NOT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id));
CREATE TABLE captchas(id CHAR(32) PRIMARY KEY, answer INT NOT NULL, expires_at DATETIME NOT NULL);
CREATE TABLE email_codes(email VARCHAR(120) PRIMARY KEY, code CHAR(6) NOT NULL,
 tries INT NOT NULL DEFAULT 0, expires_at DATETIME NOT NULL);
CREATE TABLE subjects(id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(80) NOT NULL);
CREATE TABLE tutor_subjects(tutor_id INT, subject_id INT, PRIMARY KEY(tutor_id,subject_id),
 FOREIGN KEY(tutor_id) REFERENCES users(id), FOREIGN KEY(subject_id) REFERENCES subjects(id));
CREATE TABLE rooms(id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(40) NOT NULL, capacity INT NOT NULL);
CREATE TABLE slots(id INT AUTO_INCREMENT PRIMARY KEY, tutor_id INT NOT NULL, subject_id INT NOT NULL,
 room_id INT NOT NULL, start_at DATETIME NOT NULL, end_at DATETIME NOT NULL,
 FOREIGN KEY(tutor_id) REFERENCES users(id), FOREIGN KEY(subject_id) REFERENCES subjects(id),
 FOREIGN KEY(room_id) REFERENCES rooms(id));
CREATE TABLE reservations(id INT AUTO_INCREMENT PRIMARY KEY, slot_id INT NOT NULL, student_id INT NOT NULL,
 UNIQUE(slot_id,student_id), FOREIGN KEY(slot_id) REFERENCES slots(id),
 FOREIGN KEY(student_id) REFERENCES users(id));
INSERT INTO subjects(name) VALUES('Java'),('Data Structures'),('Databases'),('Calculus');
INSERT INTO rooms(name,capacity) VALUES('Room A',3),('Room B',5),('Room C',1);
