typedef struct { char pad[-2]; int x; } Bad;
typedef struct { S next; int x; } S;
typedef struct { char a[1073741824]; int (*cb)(int); } Big;
struct Truncated { int x;
