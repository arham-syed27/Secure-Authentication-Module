/*
 * Secure Authentication Module
 * 
 * Compilation command: 
 * gcc main.c -lssl -lcrypto -o auth_app
 * 
 * Run command:
 * ./auth_app
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define MAX_USER_LEN 50
#define MAX_PASS_LEN 50
#define SALT_LEN 16
#define HASH_LEN 32  // SHA-256 output length in bytes
#define USER_FILE "users.txt"
#define MAX_LOGIN_ATTEMPTS 3

/*
 * Securely clear memory containing sensitive data
 */
void clear_memory(char *buffer, size_t size) {
    volatile char *p = buffer;
    for (size_t i = 0; i < size; i++) {
        p[i] = 0;
    }
}

/*
 * Read user input safely to avoid buffer overflows.
 */
void read_input(const char *prompt, char *buffer, size_t size) {
    printf("%s", prompt);
    if (fgets(buffer, (int)size, stdin) != NULL) {
        size_t len = strlen(buffer);
        // Remove trailing newlines and carriage returns (Fixes Windows/WSL bugs)
        while (len > 0 && (buffer[len - 1] == '\n' || buffer[len - 1] == '\r')) {
            buffer[len - 1] = '\0';
            len--;
        }
    }
}

void bytes_to_hex(const unsigned char *bytes, size_t len, char *hex_out) {
    for (size_t i = 0; i < len; i++) {
        sprintf(hex_out + (i * 2), "%02x", bytes[i]);
    }
    hex_out[len * 2] = '\0';
}

void hex_to_bytes(const char *hex_in, unsigned char *bytes_out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        sscanf(hex_in + (i * 2), "%2hhx", &bytes_out[i]);
    }
}

void generate_salt(unsigned char *salt, size_t len) {
    if (RAND_bytes(salt, (int)len) != 1) {
        printf("Error: Failed to generate random salt.\n");
        exit(EXIT_FAILURE);
    }
}

void hash_password(const char *password, const unsigned char *salt, unsigned char *hash_out) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (mdctx == NULL) {
        printf("Error: Failed to create hash context.\n");
        exit(EXIT_FAILURE);
    }

    unsigned int md_len;
    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(mdctx, salt, SALT_LEN);
    EVP_DigestUpdate(mdctx, password, strlen(password));
    EVP_DigestFinal_ex(mdctx, hash_out, &md_len);
    EVP_MD_CTX_free(mdctx);
}

int generate_otp() {
    unsigned int otp;
    if (RAND_bytes((unsigned char*)&otp, sizeof(otp)) != 1) {
        srand((unsigned int)time(NULL));
        otp = rand();
    }
    return 100000 + (otp % 900000); 
}

void register_user() {
    char username[MAX_USER_LEN];
    char password[MAX_PASS_LEN];
    unsigned char salt[SALT_LEN];
    unsigned char hash[HASH_LEN];
    char salt_hex[SALT_LEN * 2 + 1];
    char hash_hex[HASH_LEN * 2 + 1];

    read_input("Enter new username: ", username, sizeof(username));
    read_input("Enter new password: ", password, sizeof(password));

    generate_salt(salt, SALT_LEN);
    hash_password(password, salt, hash);

    bytes_to_hex(salt, SALT_LEN, salt_hex);
    bytes_to_hex(hash, HASH_LEN, hash_hex);

    FILE *fp = fopen(USER_FILE, "a");
    if (fp == NULL) {
        printf("[LOG] Error: Could not open user file for writing.\n");
        clear_memory(password, sizeof(password));
        return;
    }

    // Using colon instead of space to allow spaces in username
    fprintf(fp, "%s:%s:%s\n", username, salt_hex, hash_hex);
    fclose(fp);

    printf("[LOG] User '%s' registered successfully.\n", username);

    clear_memory(password, sizeof(password));
}

void login_user() {
    char username[MAX_USER_LEN];
    char password[MAX_PASS_LEN];
    
    char file_user[MAX_USER_LEN];
    char file_salt_hex[SALT_LEN * 2 + 1];
    char file_hash_hex[HASH_LEN * 2 + 1];
    
    unsigned char salt_bytes[SALT_LEN];
    unsigned char computed_hash[HASH_LEN];
    char computed_hash_hex[HASH_LEN * 2 + 1];

    int attempts = 0;
    int authenticated = 0;

    read_input("Enter username: ", username, sizeof(username));

    FILE *fp = fopen(USER_FILE, "r");
    if (fp == NULL) {
        printf("[LOG] Error: User file not found. Please register users first.\n");
        return;
    }

    int user_found = 0;
    // Reading strings separated by colons instead of spaces
    while (fscanf(fp, " %49[^:]:%32[^:]:%64s", file_user, file_salt_hex, file_hash_hex) == 3) {
        if (strcmp(username, file_user) == 0) {
            user_found = 1;
            break;
        }
    }
    fclose(fp);

    if (!user_found) {
        printf("[LOG] Login failed: User '%s' not found.\n", username);
        return;
    }

    hex_to_bytes(file_salt_hex, salt_bytes, SALT_LEN);

    while (attempts < MAX_LOGIN_ATTEMPTS && !authenticated) {
        printf("\nAttempt %d of %d\n", attempts + 1, MAX_LOGIN_ATTEMPTS);
        read_input("Enter password: ", password, sizeof(password));

        hash_password(password, salt_bytes, computed_hash);
        bytes_to_hex(computed_hash, HASH_LEN, computed_hash_hex);

        if (strcmp(file_hash_hex, computed_hash_hex) == 0) {
            authenticated = 1;
        } else {
            printf("[LOG] Login failed: Incorrect password.\n");
            attempts++;
        }

        clear_memory(password, sizeof(password));
    }

    if (!authenticated) {
        printf("[LOG] Login failed: Maximum attempts (%d) reached for '%s'.\n", MAX_LOGIN_ATTEMPTS, username);
        return;
    }

    int generated_otp = generate_otp();
    
    printf("\n[MFA SIMULATION] An OTP has been generated for your account.\n");
    printf("[MFA SIMULATION] Your OTP code is: %d\n\n", generated_otp); 

    char otp_input[10];
    read_input("Enter the 6-digit OTP: ", otp_input, sizeof(otp_input));
    int entered_otp = atoi(otp_input);

    if (entered_otp == generated_otp) {
        printf("[LOG] Login successful! Welcome securely, %s.\n", username);
    } else {
        printf("[LOG] Login failed: Invalid OTP.\n");
    }
}

int main() {
    int choice;
    char input[10];

    while (1) {
        printf("\n=========================================\n");
        printf("   Secure Authentication Module (C/Linux)\n");
        printf("=========================================\n");
        printf("1. Register New User\n");
        printf("2. Login User\n");
        printf("3. Exit\n");
        printf("=========================================\n");
        
        read_input("Enter your choice: ", input, sizeof(input));
        choice = atoi(input);

        switch (choice) {
            case 1:
                register_user();
                break;
            case 2:
                login_user();
                break;
            case 3:
                printf("Exiting application securely...\n");
                return 0;
            default:
                printf("Invalid choice. Please enter 1, 2, or 3.\n");
        }
    }
    return 0;
}
