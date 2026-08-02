/*
 * vulnsample -- a deliberately vulnerable program used to test ClawMark.
 *
 * Two jobs:
 *   1. Ground truth for reconstruction. The source is right here, so decompiled
 *      output can be diffed against what the compiler actually consumed.
 *   2. Known-answer test for the SAST scan. Every vulnerability below is
 *      intentional and tagged with its CWE, so a scan that misses one is a
 *      false negative we can point at.
 *
 * Deliberately exercises the things that have broken reconstruction before:
 * a struct accessed through a pointer, a function-pointer dispatch table,
 * URL and format-string literals, and a mix of function signatures.
 *
 * NOT FOR EXECUTION. Build it, analyze it, do not run it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_RECORDS 16
#define NAME_LEN 32
#define AUDIT_ENDPOINT "https://audit.internal.example.com/api/v1/events"

/* Hardcoded credential -- CWE-798 */
static const char *API_TOKEN = "sk_live_9f3c1a77b204e8d6";

struct record {
    int id;
    int is_admin;
    char name[NAME_LEN];
    char *notes;
};

static struct record *g_records[MAX_RECORDS];
static int g_count = 0;

/* Reads a line from stdin into caller-provided storage. */
void read_line(char *dest, int cap)
{
    if (fgets(dest, cap, stdin)) {
        dest[strcspn(dest, "\n")] = '\0';
    }
}

/*
 * CWE-120: strcpy into a fixed 32-byte field with no length check.
 * Any name longer than 31 bytes overflows into is_admin and beyond.
 */
struct record *record_create(int id, const char *name)
{
    struct record *r = malloc(sizeof(struct record));
    if (!r) {
        return NULL;
    }
    r->id = id;
    r->is_admin = 0;
    r->notes = NULL;
    strcpy(r->name, name);
    return r;
}

/*
 * CWE-190: count * size can wrap, so malloc gets a small allocation
 * while the caller believes it got a large one.
 */
char *alloc_notes(unsigned int count, unsigned int size)
{
    unsigned int total = count * size;
    char *buf = malloc(total);
    if (buf) {
        memset(buf, 0, total);
    }
    return buf;
}

/*
 * CWE-134: user-controlled string passed as the format argument.
 */
void log_event(const char *user_supplied)
{
    printf("[audit] posting to %s\n", AUDIT_ENDPOINT);
    printf(user_supplied);
    printf("\n");
}

/*
 * CWE-78: user input concatenated into a shell command.
 */
void export_record(const char *filename)
{
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "cat /var/records/%s | gzip > /tmp/export.gz", filename);
    system(cmd);
}

/*
 * CWE-22: no normalization, so "../.." escapes the intended directory.
 */
int load_profile(const char *relative_path)
{
    char path[256];
    FILE *fp;

    snprintf(path, sizeof(path), "/var/profiles/%s", relative_path);
    fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    fclose(fp);
    return 0;
}

/*
 * CWE-416: the record is freed, then its fields are read on the audit path.
 */
void delete_record(int index)
{
    struct record *r;

    if (index < 0 || index >= g_count) {
        return;
    }
    r = g_records[index];
    free(r->notes);
    free(r);

    printf("[audit] removed record %d (%s)\n", r->id, r->name);
    g_records[index] = NULL;
}

/*
 * CWE-787: writes at a caller-supplied index with only an upper-bound check,
 * so a negative index writes before the array.
 */
void set_admin(int index, int value)
{
    if (index >= MAX_RECORDS) {
        return;
    }
    if (g_records[index]) {
        g_records[index]->is_admin = value;
    }
}

int authenticate(const char *token)
{
    /* CWE-208: length-dependent comparison leaks token length by timing. */
    return strcmp(token, API_TOKEN) == 0;
}

void print_menu(void)
{
    puts("1) add record");
    puts("2) delete record");
    puts("3) export record");
    puts("4) load profile");
    puts("5) quit");
}

int main(int argc, char **argv)
{
    char line[64];
    char name[128];
    int choice;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc > 1 && !authenticate(argv[1])) {
        puts("bad token");
        return 1;
    }

    for (;;) {
        print_menu();
        read_line(line, sizeof(line));
        choice = atoi(line);

        if (choice == 1) {
            printf("name: ");
            read_line(name, sizeof(name));
            if (g_count < MAX_RECORDS) {
                struct record *r = record_create(g_count, name);
                if (r) {
                    r->notes = alloc_notes(64, 8);
                    g_records[g_count++] = r;
                }
            }
        } else if (choice == 2) {
            printf("index: ");
            read_line(line, sizeof(line));
            delete_record(atoi(line));
        } else if (choice == 3) {
            printf("file: ");
            read_line(name, sizeof(name));
            export_record(name);
        } else if (choice == 4) {
            printf("profile: ");
            read_line(name, sizeof(name));
            if (load_profile(name) != 0) {
                log_event(name);
            }
        } else if (choice == 5) {
            break;
        }
    }

    return 0;
}
