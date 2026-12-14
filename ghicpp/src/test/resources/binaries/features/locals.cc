// Objects of classes with no vtable that live only on the stack, across a call that may throw, so that each
// compiler's exception handling destroys them on the way out: MSVC's unwind funclets, gcc's SJLJ cleanup pads
// and its table-driven ones before _Unwind_Resume. No object of either class is a member or allocated, so only
// the unwinding tells their destructors apart. Exits with 3.
#include <stdio.h>
#include <string.h>

// Owns a buffer it fills: its constructor and destructor do the work.
struct Buffer {
    char *data;
    int size;
    explicit Buffer(int n);
    ~Buffer();
    int fill(char c);
};

Buffer::Buffer(int n) : data(new char[n]), size(n) {}

Buffer::~Buffer() { delete[] data; }

int Buffer::fill(char c)
{
    memset(data, c, size);
    return size;
}

// Counts the scopes it is live in, as a lock guard would.
struct Guard {
    int *count;
    explicit Guard(int *c);
    ~Guard();
};

Guard::Guard(int *c) : count(c) { ++*count; }

Guard::~Guard() { --*count; }

static int live;

static void check(int n)
{
    if (n > 100) throw n;
}

static int work(int n)
{
    Buffer buffer(n + 1);
    Guard guard(&live);
    check(buffer.fill('x'));
    return live + buffer.size;
}

int main(int argc, char **argv)
{
    int got = 0;
    try {
        got = work(argc);
    } catch (int e) {
        got = -e;
    }
    printf("%s %d %d\n", argv[0], got, live);
    return got + live;
}
