
#include <stdio.h>
#include <string.h>

// mirrors gnss.c:175-190 with a small nmea_part to make the effect visible
struct { char nmea_part[16]; } msg;

static void try_it(const char *label, const char *nmea_str) {
    size_t len = strlen(nmea_str);
    size_t min = (len < sizeof msg.nmea_part - 1) ? len : sizeof msg.nmea_part - 1;

    memset(&msg, 0, sizeof msg);
    memcpy(msg.nmea_part, nmea_str, min);
    msg.nmea_part[min] = '\0';
    printf("%-22s len=%2zu min=%2zu first=[%s]\n", label, len, min, msg.nmea_part);

    // the second publish: strncpy with the WRONG length
    memset(&msg, 0, sizeof msg);
    strncpy(msg.nmea_part, nmea_str + min, sizeof msg.nmea_part - 1);
    msg.nmea_part[sizeof msg.nmea_part - 1] = '\0';
    printf("%-22s                    second=[%s]  (source had %zu bytes left)\n",
           "", msg.nmea_part, len - min);
}

int main(void) {
    // CONTROL: a string shorter than the buffer - min == len, so source+min is the terminator
    try_it("CONTROL short", "abc");
    // TREATMENT: a string exactly one buffer long - min = 15, 1 byte left
    try_it("EXACT", "0123456789abcde");
    // TREATMENT: a longer string - min = 15, many bytes left
    try_it("LONGER", "0123456789abcdefghijklmnopqrstuvwxyz");
    return 0;
}
