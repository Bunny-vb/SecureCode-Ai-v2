#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void greet_user(const char *input) {
    char buffer[32];
    strcpy(buffer, input);
    printf(buffer);
}

void read_line() {
    char name[16];
    gets(name);
    system(name);
}
