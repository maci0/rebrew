void fuzzed(char *d, char *s, char *fmt) {
    strcpy(d, s);
    printf(fmt);
    memcpy(d, s, n);
    system(d);
}
