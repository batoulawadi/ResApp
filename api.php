<?php
// Kel request: POST JSON {"action": "...", "token": "..."}
header('Content-Type: application/json');
date_default_timezone_set('Asia/Beirut');
// Wasmer bya3te hal values lal app (environment variables), fa ma fi password bl code
$db = new PDO('mysql:host=' . getenv('DB_HOST') . ';port=' . getenv('DB_PORT') . ';dbname=' . getenv('DB_NAME') . ';charset=utf8mb4',
  getenv('DB_USERNAME'), getenv('DB_PASSWORD'),
  [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$in = json_decode(file_get_contents('php://input'), true) ?: [];

// prepared statements = protection men SQL injection
function q($sql, $p = []) { global $db; $s = $db->prepare($sql); $s->execute($p); return $s; }
function out($d) { echo json_encode(['ok' => true, 'data' => $d]); exit; }
function fail($m) { global $db; if ($db->inTransaction()) $db->rollBack();
  echo json_encode(['ok' => false, 'error' => $m]); exit; }
function v($k) { global $in; $x = trim((string)($in[$k] ?? '')); if ($x === '') fail("Missing $k"); return $x; }
function auth($role = null) {
  $u = q('SELECT u.id,u.name,u.role FROM sessions s JOIN users u ON u.id=s.user_id
          WHERE s.token=? AND s.expires_at>?', [v('token'), now()])->fetch();
  if (!$u) fail('SESSION');
  if ($role && $u['role'] !== $role) fail('Not allowed');
  return $u;
}
function now($plus = 0) { return date('Y-m-d H:i:s', time() + $plus); }
function captcha() {
  $r = q('SELECT answer FROM captchas WHERE id=? AND expires_at>?', [v('captcha_id'), now()])->fetch();
  q('DELETE FROM captchas WHERE id=?', [v('captcha_id')]); // single use
  if (!$r || (int)v('captcha') !== (int)$r['answer']) fail('Wrong CAPTCHA');
}
// ersel email 3an tari2 Google Apps Script (men Gmail)
function send_mail($to, $text) {
  $ctx = stream_context_create(['http' => ['method' => 'POST',
    'header' => 'Content-Type: application/x-www-form-urlencoded',
    'content' => http_build_query(['key' => getenv('MAIL_KEY'), 'to' => $to, 'text' => $text])]]);
  return trim((string)@file_get_contents(getenv('MAIL_URL'), false, $ctx)) === 'ok';
}
const SLOT = 'SELECT s.id,s.start_at,s.end_at,s.subject_id,s.room_id,j.name subject,t.name tutor,
  m.name room,m.capacity,(SELECT COUNT(*) FROM reservations r WHERE r.slot_id=s.id) booked
  FROM slots s JOIN subjects j ON j.id=s.subject_id JOIN users t ON t.id=s.tutor_id
  JOIN rooms m ON m.id=s.room_id';

switch (v('action')) {
case 'captcha':
  $id = bin2hex(random_bytes(16)); $a = random_int(2, 20); $b = random_int(2, 20);
  q('INSERT INTO captchas VALUES(?,?,?)', [$id, $a + $b, now(300)]);
  out(['id' => $id, 'question' => "$a + $b = ?"]);

case 'send_code':
  captcha(); $email = strtolower(v('email'));
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Invalid email');
  $code = (string)random_int(100000, 999999);
  q('REPLACE INTO email_codes VALUES(?,?,0,?)', [$email, $code, now(600)]);
  if (!send_mail($email, "Code: $code")) fail('Email could not be sent');
  out(true);

case 'register':
  $email = strtolower(v('email')); $role = v('role');
  if (!in_array($role, ['student', 'tutor'])) fail('Bad role');
  if (strlen(v('password')) < 8) fail('Password: 8+ characters');
  $c = q('SELECT * FROM email_codes WHERE email=? AND expires_at>?', [$email, now()])->fetch();
  if (!$c || $c['tries'] >= 5) fail('Request a new code');
  if ($c['code'] !== v('code')) { q('UPDATE email_codes SET tries=tries+1 WHERE email=?', [$email]); fail('Wrong code'); }
  if (q('SELECT 1 FROM users WHERE email=?', [$email])->fetch()) fail('Email already used');
  q('INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)',
    [v('name'), $email, password_hash(v('password'), PASSWORD_DEFAULT), $role]);
  q('DELETE FROM email_codes WHERE email=?', [$email]);
  out(true);

case 'login':
  captcha();
  $u = q('SELECT * FROM users WHERE email=?', [strtolower(v('email'))])->fetch();
  if (!$u || !password_verify(v('password'), $u['password'])) fail('Wrong email or password');
  $t = bin2hex(random_bytes(32));
  q('INSERT INTO sessions VALUES(?,?,?)', [$t, $u['id'], now(86400)]); // 24 hours
  out(['token' => $t, 'role' => $u['role'], 'name' => $u['name']]);

case 'logout': q('DELETE FROM sessions WHERE token=?', [v('token')]); out(true);

case 'lists':
  $u = auth();
  out(['subjects' => q('SELECT * FROM subjects')->fetchAll(), 'rooms' => q('SELECT * FROM rooms')->fetchAll(),
    'mine' => q('SELECT subject_id FROM tutor_subjects WHERE tutor_id=?', [$u['id']])->fetchAll(PDO::FETCH_COLUMN)]);

case 'toggle_subject':
  $u = auth('tutor'); $p = [$u['id'], v('subject_id')];
  if (!q('DELETE FROM tutor_subjects WHERE tutor_id=? AND subject_id=?', $p)->rowCount())
    q('INSERT INTO tutor_subjects VALUES(?,?)', $p);
  out(true);

case 'save_slot': // id=0: slot jdid, otherwise update
  $u = auth('tutor'); $id = (int)($in['id'] ?? 0);
  $s = strtotime(v('start')); $e = strtotime(v('end'));
  if (!$s || !$e || $e <= $s || $s <= time()) fail('Invalid time');
  $s = date('Y-m-d H:i:s', $s); $e = date('Y-m-d H:i:s', $e);
  $db->beginTransaction();
  // lock: ma byekhdo 2 requests nafs el wa2et b nafs el la7za
  q('SELECT id FROM users WHERE id=? FOR UPDATE', [$u['id']]);
  if (!q('SELECT id FROM rooms WHERE id=? FOR UPDATE', [v('room_id')])->fetch()) fail('No such room');
  if (!q('SELECT 1 FROM tutor_subjects WHERE tutor_id=? AND subject_id=?', [$u['id'], v('subject_id')])->fetch())
    fail('Add this subject to your subjects first');
  if ($id) {
    if (!q('SELECT 1 FROM slots WHERE id=? AND tutor_id=? FOR UPDATE', [$id, $u['id']])->fetch()) fail('Not your slot');
    if (q('SELECT 1 FROM reservations WHERE slot_id=?', [$id])->fetch()) fail('Slot already reserved');
  }
  // overlap: start1 < end2 AND end1 > start2
  if (q('SELECT 1 FROM slots WHERE id<>? AND (tutor_id=? OR room_id=?) AND start_at<? AND end_at>?',
      [$id, $u['id'], v('room_id'), $e, $s])->fetch()) fail('Tutor or room conflict');
  $p = [v('subject_id'), v('room_id'), $s, $e, $u['id']];
  if ($id) q('UPDATE slots SET subject_id=?,room_id=?,start_at=?,end_at=? WHERE tutor_id=? AND id=?', [...$p, $id]);
  else q('INSERT INTO slots(subject_id,room_id,start_at,end_at,tutor_id) VALUES(?,?,?,?,?)', $p);
  $db->commit(); out(true);

case 'delete_slot':
  $u = auth('tutor'); $db->beginTransaction();
  if (!q('SELECT 1 FROM slots WHERE id=? AND tutor_id=? FOR UPDATE', [v('id'), $u['id']])->fetch()) fail('Not your slot');
  if (q('SELECT 1 FROM reservations WHERE slot_id=?', [v('id')])->fetch()) fail('Slot already reserved');
  q('DELETE FROM slots WHERE id=?', [v('id')]); $db->commit(); out(true);

case 'search':
  $u = auth('student');
  out(q(SLOT . ' WHERE s.subject_id=? AND s.start_at>=? AND s.start_at<=? AND s.start_at>?
    AND NOT EXISTS(SELECT 1 FROM reservations r JOIN slots x ON x.id=r.slot_id
      WHERE r.student_id=? AND x.start_at<s.end_at AND x.end_at>s.start_at) HAVING booked<capacity ORDER BY start_at',
    [v('subject_id'), v('from'), v('to'), now(), $u['id']])->fetchAll());

case 'reserve':
  $u = auth('student'); $db->beginTransaction();
  q('SELECT id FROM users WHERE id=? FOR UPDATE', [$u['id']]);
  q('SELECT id FROM slots WHERE id=? FOR UPDATE', [v('id')]);
  $s = q(SLOT . ' WHERE s.id=? FOR UPDATE', [v('id')])->fetch();
  if (!$s || $s['start_at'] <= now()) fail('Slot not available');
  if ($s['booked'] >= $s['capacity']) fail('Room is full');
  if (q('SELECT 1 FROM reservations r JOIN slots x ON x.id=r.slot_id WHERE r.student_id=? AND x.start_at<? AND x.end_at>?',
      [$u['id'], $s['end_at'], $s['start_at']])->fetch()) fail('You have a conflicting reservation');
  q('INSERT INTO reservations(slot_id,student_id) VALUES(?,?)', [v('id'), $u['id']]);
  $db->commit(); out(true);

case 'mine':
  $u = auth();
  if ($u['role'] === 'student')
    out(q(SLOT . ' WHERE s.id IN (SELECT slot_id FROM reservations WHERE student_id=?) ORDER BY s.start_at', [$u['id']])->fetchAll());
  // tutor byeshouf asame el students kamen
  $sql = str_replace(' FROM slots s', ',(SELECT GROUP_CONCAT(p.name) FROM reservations r JOIN users p
    ON p.id=r.student_id WHERE r.slot_id=s.id) students FROM slots s', SLOT);
  out(q($sql . ' WHERE s.tutor_id=? ORDER BY s.start_at', [$u['id']])->fetchAll());

case 'tutors':
  auth('admin');
  out(q("SELECT u.name,u.email,
    (SELECT GROUP_CONCAT(j.name) FROM tutor_subjects ts JOIN subjects j ON j.id=ts.subject_id WHERE ts.tutor_id=u.id) subjects,
    (SELECT GROUP_CONCAT(start_at,' -> ',end_at SEPARATOR '\n') FROM slots WHERE tutor_id=u.id AND end_at>?) slots
    FROM users u WHERE u.role='tutor'", [now()])->fetchAll());

case 'history':
  auth('admin');
  out(q('SELECT st.name student,t.name tutor,j.name subject,m.name room,s.start_at,s.end_at
    FROM reservations r JOIN slots s ON s.id=r.slot_id JOIN users st ON st.id=r.student_id
    JOIN users t ON t.id=s.tutor_id JOIN subjects j ON j.id=s.subject_id JOIN rooms m ON m.id=s.room_id
    ORDER BY s.start_at DESC')->fetchAll());

case 'top': // bas el sessions li khalso
  auth('admin');
  out(q('SELECT t.name,COUNT(*) total FROM reservations r JOIN slots s ON s.id=r.slot_id
    JOIN users t ON t.id=s.tutor_id WHERE s.end_at<=? GROUP BY t.id,t.name ORDER BY total DESC LIMIT 10', [now()])->fetchAll());

default: fail('Unknown action');
}
