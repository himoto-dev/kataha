#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define PART 16

static void probe(const char *label, size_t total) {
    char *s = malloc(total + 1);
    memset(s, 'A', total);
    s[total] = 0;
    for (size_t i = 0; i < total && i < 12; ++i) s[i] = (char)('a' + i);

    size_t len = strlen(s);
    size_t min = (len < PART - 1) ? len : PART - 1;

    char out[PART];
    memset(out, 0, sizeof out);
    strncpy(out, s + min, PART - 1);
    out[PART - 1] = 0;

    printf("%-16s total=%2zu min=%2zu remaining=%2zu -> [%s]\n",
           label, total, min, len - min, out);
    free(s);
}

int main(void) {
    probe("CONTROL exactly", 15);
    probe("TREATMENT 16", 16);
    probe("TREATMENT 20", 20);
    probe("TREATMENT 40", 40);
    return 0;
}
