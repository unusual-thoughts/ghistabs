// A factory whose two branches build different classes of one hierarchy: BinParser through a real call
// to its constructor, TxtParser with its constructor inlined (Parser() called, then TxtParser's vptr
// stored). Both `new` results meet in one variable after the branches, so a decompiler joins them, and the
// two allocations differ in size (0x48 against 0xc). Class recovery must still give TxtParser the base
// Parser and the size 0xc, not BinParser's. Built optimised, or nothing is inlined; gcc 2.x has no
// noinline, so there it may inline both constructors or neither. Prints one line and exits 7.
#include <stdio.h>

// noinline goes in front for MSVC and behind the declarator for gcc: gcc 3.2/3.3 don't parse it in front
#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#define NOINLINE_GNU
#elif defined(__GNUC__) && __GNUC__ >= 3
#define NOINLINE
#define NOINLINE_GNU __attribute__((noinline))
#else
#define NOINLINE
#define NOINLINE_GNU
#endif

struct Parser {
    NOINLINE Parser() NOINLINE_GNU;
    virtual ~Parser() {}
    virtual int kind() const { return 0; }
    int line;
};
Parser::Parser() : line(0) {}

struct BinParser : Parser {
    NOINLINE BinParser() NOINLINE_GNU;
    int kind() const { return 1; }
    char buf[0x40];   // allocated larger than TxtParser, so a wrong size shows
};
BinParser::BinParser() { buf[0] = 0; }

struct TxtParser : Parser {
    TxtParser() : col(0) {}   // inlined into the factory
    int kind() const { return 2; }
    int col;
};

NOINLINE Parser *openParser(int bin) NOINLINE_GNU;
Parser *openParser(int bin)
{
    Parser *p = bin ? (Parser *)(new BinParser) : (Parser *)(new TxtParser);   // parenthesised for gcc 3.2/3.3
    p->line = p->kind();   // used after the branches merge, so both `new` results meet in one variable
    return p;
}

int main(int argc, char **argv)
{
    Parser *pp = openParser(argc > 1);
    printf("parser %d %d %s\n", pp->kind(), pp->line, argv[0] ? "ok" : "");
    delete pp;
    return 7;
}
