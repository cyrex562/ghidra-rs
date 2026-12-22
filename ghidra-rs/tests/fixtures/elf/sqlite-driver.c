/* Driver for the sqlite-O2 fixture: opens ":memory:", runs each argv statement and prints the rows. */
#include <stdio.h>
#include "sqlite3.h"

static int print_row(void *unused, int ncols, char **vals, char **names) {
    (void)unused;
    for (int i = 0; i < ncols; i++)
        printf("%s%s=%s", i ? " " : "", names[i], vals[i] ? vals[i] : "NULL");
    printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    sqlite3 *db = 0;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        fprintf(stderr, "open: %s\n", sqlite3_errmsg(db));
        return 1;
    }
    for (int i = 1; i < argc; i++) {
        char *err = 0;
        if (sqlite3_exec(db, argv[i], print_row, 0, &err) != SQLITE_OK) {
            fprintf(stderr, "error: %s\n", err);
            sqlite3_free(err);
            sqlite3_close(db);
            return 1;
        }
    }
    sqlite3_close(db);
    return 0;
}
