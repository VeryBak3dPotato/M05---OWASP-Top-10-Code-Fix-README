# OWASP Top 10 Vulnerabilities: Examples and Fixes

This README provides code samples, explanations, and secure fixes for each of the OWASP Top 10 vulnerabilities. Each section includes:
- Vulnerable code in Python, Java, or JavaScript
- Detailed explanation of the security flaw
- Secure, corrected code
- How the fix improves security
- Reference to official OWASP materials

---

## 1. Broken Access Control

**JavaScript (Express):**
```js
app.get('/profile/:userId', (req, res) => {
    User.findById(req.params.userId, (err, user) => {
        if (err) return res.status(500).send(err);
        res.json(user);
    });
});
```
**Flaw:** No check that the requesting user is authorized to view the profile. Any user can access any profile.

**Fix:**
```js
app.get('/profile/:userId', (req, res) => {
    if (req.user.id !== req.params.userId && !req.user.isAdmin) {
        return res.status(403).send('Forbidden');
    }
    User.findById(req.params.userId, (err, user) => {
        if (err) return res.status(500).send(err);
        if (!user) return res.status(404).send('User not found');
        res.json(user);
    });
});
```
**Improvement:** Checks user identity or admin status before returning data.

[OWASP Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)

---

**Python (Flask):**
```python
@app.route('/account/<user_id>')
def get_account(user_id):
    user = db.query(User).filter_by(id=user_id).first()
    return jsonify(user.to_dict())
```
**Flaw:** Any user can access any account by specifying the user ID.

**Fix:**
```python
@app.route('/account/<user_id>')
@login_required
def get_account(user_id):
    if str(current_user.id) != user_id and not current_user.is_admin:
        return jsonify({'error': 'Forbidden'}), 403
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify(user.to_dict())
```
**Improvement:** Only account owner or admin can access account info.

---

## 2. Cryptographic Failures

**Java:**
```java
public String hashPassword(String password) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(password.getBytes());
    byte[] digest = md.digest();
    return DatatypeConverter.printHexBinary(digest);
}
```
**Flaw:** Uses MD5, which is insecure for password hashing.

**Fix:**
```java
public String hashPassword(String password, String salt) throws NoSuchAlgorithmException, InvalidKeySpecException {
    int iterations = 65536;
    int keyLength = 256;
    PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt.getBytes(), iterations, keyLength);
    SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    byte[] hash = skf.generateSecret(spec).getEncoded();
    return Base64.getEncoder().encodeToString(hash);
}
```
**Improvement:** Uses PBKDF2 with salt and iterations for secure password storage.

[OWASP Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)

---

**Python:**
```python
import hashlib

def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest()
```
**Flaw:** Uses SHA-1, which is insecure for password hashing.

**Fix:**
```python
import bcrypt

def hash_password(password):
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode(), salt)
    return hashed.decode()
```
**Improvement:** Uses bcrypt for slow, salted, adaptive password hashing.

---

## 3. Injection

**Java (SQL Injection):**
```java
String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = '" + username + "'";
Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery(query);
```
**Flaw:** Directly concatenates user input into SQL query.

**Fix:**
```java
String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = ?";
PreparedStatement pstmt = connection.prepareStatement(query);
pstmt.setString(1, username);
ResultSet rs = pstmt.executeQuery();
```
**Improvement:** Uses parameterized queries to prevent SQL injection.

[OWASP Injection](https://owasp.org/Top10/A03_2021-Injection/)

---

**JavaScript (NoSQL Injection):**
```js
app.get('/user', (req, res) => {
    db.collection('users').findOne({ username: req.query.username }, (err, user) => {
        if (err) throw err;
        res.json(user);
    });
});
```
**Flaw:** Directly uses user input in NoSQL query.

**Fix:**
```js
app.get('/user', (req, res) => {
    const username = req.query.username;
    if (typeof username !== 'string') {
        return res.status(400).send('Invalid username');
    }
    db.collection('users').findOne({ username: username }, (err, user) => {
        if (err) return res.status(500).send('Server error');
        res.json(user);
    });
});
```
**Improvement:** Validates input type to prevent NoSQL injection.

---

## 4. Insecure Design

**Python (Flask):**
```python
@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    new_password = request.form['new_password']
    user = User.query.filter_by(email=email).first()
    user.password = new_password
    db.session.commit()
    return 'Password reset'
```
**Flaw:** Allows password reset with only email and new password, no verification.

**Fix:**
```python
@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    token = request.form['token']
    new_password = request.form['new_password']
    user = User.query.filter_by(email=email).first()
    if not user or not verify_reset_token(user, token):
        return 'Invalid or expired token', 400
    user.password = hash_password(new_password)
    db.session.commit()
    return 'Password reset'
```
**Improvement:** Requires a valid reset token and hashes the password.

[OWASP Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)

---

## 5. Software and Data Integrity Failures

**JavaScript:**
```html
<script src="https://cdn.example.com/lib.js"></script>
```
**Flaw:** Loads third-party script without integrity checking.

**Fix:**
```html
<script src="https://cdn.example.com/lib.js"
        integrity="sha384-abc123..." 
        crossorigin="anonymous"></script>
```
**Improvement:** Uses Subresource Integrity (SRI) to verify script integrity.

[OWASP Software and Data Integrity Failures](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/)

---

## 6. Server-Side Request Forgery (SSRF)

**Python:**
```python
url = input("Enter URL: ")
response = requests.get(url)
print(response.text)
```
**Flaw:** Allows user to specify any URL, including internal resources.

**Fix:**
```python
import re
import requests

def is_safe_url(url):
    allowed = re.match(r'^https?://(www\.)?example\.com(/|$)', url)
    return bool(allowed)

url = input("Enter URL: ")
if not is_safe_url(url):
    print("Invalid or unsafe URL")
else:
    response = requests.get(url)
    print(response.text)
```
**Improvement:** Restricts requests to whitelisted domains.

[OWASP SSRF](https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/)

---

## 7. Identification and Authentication Failures

**Java:**
```java
if (inputPassword.equals(user.getPassword())) { 
    // Login success
}
```
**Flaw:** Compares plaintext passwords; stores passwords in plaintext.

**Fix:**
```java
public boolean verifyPassword(String inputPassword, String storedHash, String salt) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    md.update(salt.getBytes());
    byte[] inputHash = md.digest(inputPassword.getBytes());
    byte[] storedHashBytes = Base64.getDecoder().decode(storedHash);
    return MessageDigest.isEqual(inputHash, storedHashBytes);
}
// Usage:
// if (verifyPassword(inputPassword, user.getPasswordHash(), user.getSalt())) {
//     // Login success
// }
```
**Improvement:** Stores passwords as salted hashes and uses constant-time comparison.

[OWASP Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)

---

## References
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- Each vulnerability section links to the official OWASP documentation.
