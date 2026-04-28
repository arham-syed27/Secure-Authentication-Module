# Viva Questions & Answers: Secure Authentication Module

## 1. Why is `fgets` used instead of `gets` or `scanf("%s")`?
**Answer:** The original `gets` function in C is inherently dangerous because it lacks array bounds checking. It doesn't know how large the destination buffer is and will keep writing input directly into memory until a newline is found, which is a classic cause of **Buffer Overflow** vulnerabilities. `scanf("%s")` has the same unbounded parsing issue by default. `fgets` explicitly takes the maximum size of the buffer as an argument, ensuring it never overwrites adjacent memory blocks, guaranteeing safe input handling.

## 2. Why don't we store plaintext passwords in `users.txt`?
**Answer:** Knowing or reversing a plaintext password is trivial. If an attacker gains unauthorized access to `users.txt` (via path traversal, filesystem hacks, or social engineering) and passwords are plain text, all user accounts are immediately compromised. 

## 3. What is Hashing and why are we using SHA-256?
**Answer:** Hashing is a one-way mathematical function that converts data of arbitrary size (the password) into a fixed-size string of bytes (the hash). In our code, we use SHA-256. Once hashed, you cannot effectively decode the hash back into the plaintext. When a user logs in, we re-hash their newly inputted password and compare the resulting hash to the stored hash file. SHA-256 prevents collisions (two different passwords resulting in the same hash) while having no known vulnerabilities making it industry standard.

## 4. What is a "Salt" and why do we append it to passwords?
**Answer:** A salt is a random sequence of bytes generated individually for each user during registration. We prepend this salt to the password before hashing it. 
**Why?** To defeat "Rainbow Table" attacks. A rainbow table is a database of precomputed hashes of common passwords. If two users have the password `123456`, a simple hash of them would look completely identical. When we add a unique, random salt to each user's password, even if two users choose `123456`, their distinct salts ensure the final hashes are completely different, heavily disrupting large-scale cracking efforts.

## 5. How do we ensure "Secure Memory Clearing"?
**Answer:** In system programming (C/C++), variables are temporarily stored in RAM. Specifically, the plain unhashed password typed by the user resides in the execution buffer. If the system crashes, a core dump is generated, or a malicious process accesses RAM later; they can read that password. We clear it using our custom `clear_memory` loop containing a `volatile char *` pointer. Setting the memory characters out to zero `0` ensures the sensitive plaintext password is eradicated from RAM immediately after use. The `volatile` keyword ensures that the C Compiler optimization doesn't ignore or remove the loop (which Compilers tend to do if they think the variable isn't going to be used again, seeing it as "dead code").

## 6. What is Multi-Factor Authentication (MFA) and How does the OTP function here protect the system?
**Answer:** Multi-Factor Authentication requires users to provide two or more verification factors to gain access to a resource. In our system, the factors are:
1. Something you *know* (the registered password).
2. Something you *have* (simulated via an OTP sent via email/device).
Even if an attacker somehow guesses, brute-forces, or intercepts the user’s hashed password, they still cannot gain entry without the transient **6-digit One-Time Password**, which blocks account takeovers efficiently.

## 7. How does the program limit brute-force attacks?
**Answer:** The `login_user` function strictly bounds the number of password-guessing attempts via the `MAX_LOGIN_ATTEMPTS` macro (set to 3). Iteratively failing three times will lock the session or terminate the prompt, delaying and actively disrupting automated brute-forcing code.
