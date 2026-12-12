#pragma pack(push, 1)
typedef struct { char c; int x; } P;
#pragma pack(pop)
typedef struct { char c; int x; } Q;
typedef struct { Inner inner; char c; } Outer;
struct Inner { int a; };
