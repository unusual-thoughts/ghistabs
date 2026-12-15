// TinyXML-2's node and visitor hierarchies, rebuilt from source with a program that parses, walks, edits and prints a document
// sees them, with a visitor and a printer of its own.
// project: tinyxml2 https://github.com/leethomason/tinyxml2/archive/refs/tags/10.0.0.tar.gz
// build: $CXX $CXXFLAGS -c tinyxml2.cpp && ar rcs libtinyxml2.a tinyxml2.o
// cflags: -I$P
// libs: $P/libtinyxml2.a
#include <tinyxml2.h>
#include <cstdio>
#include <deque>
#include <string>

using namespace tinyxml2;

static const char *const DOC =
    "<?xml version=\"1.0\"?>\n"
    "<!-- shapes -->\n"
    "<scene name=\"demo\" scale=\"1.5\">\n"
    "  <circle r=\"2\" filled=\"true\"/>\n"
    "  <rect w=\"3\" h=\"4\"><![CDATA[a <raw> label]]></rect>\n"
    "  <group><circle r=\"1\"/><text>hello &amp; bye</text></group>\n"
    "  <!DOCTYPE odd>\n"
    "</scene>\n";

// Counts each kind of node it is walked over.
class Census : public XMLVisitor {
public:
    bool VisitEnter(const XMLElement &e, const XMLAttribute *first) override {
        ++elements;
        for (const XMLAttribute *a = first; a; a = a->Next()) ++attributes;
        return e.Name()[0] != 'x';
    }
    bool Visit(const XMLText &t) override { t.CData() ? ++cdata : ++texts; return true; }
    bool Visit(const XMLComment &) override { ++comments; return true; }
    bool Visit(const XMLDeclaration &) override { ++declarations; return true; }
    bool Visit(const XMLUnknown &) override { ++unknowns; return true; }
    int elements = 0, attributes = 0, texts = 0, cdata = 0, comments = 0, declarations = 0, unknowns = 0;
};

// Prints into a string with every element name upper-cased, and no comments.
class ShoutingPrinter : public XMLPrinter {
public:
    ShoutingPrinter() : XMLPrinter(nullptr, true) {}
    bool VisitEnter(const XMLElement &e, const XMLAttribute *first) override {
        names.emplace_back(e.Name());
        for (char &c : names.back()) c = (char)toupper(c);
        OpenElement(names.back().c_str(), CompactMode(e));
        for (const XMLAttribute *a = first; a; a = a->Next()) PushAttribute(a->Name(), a->Value());
        return true;
    }
    bool Visit(const XMLComment &) override { return true; }

private:
    std::deque<std::string> names;
};

int main() {
    XMLDocument doc;
    if (doc.Parse(DOC) != XML_SUCCESS) {
        std::printf("parse: %s\n", doc.ErrorStr());
        return 1;
    }
    XMLElement *scene = doc.FirstChildElement("scene");
    double scale = 0;
    scene->QueryDoubleAttribute("scale", &scale);
    XMLElement *square = doc.NewElement("square");
    square->SetAttribute("side", 5);
    square->InsertEndChild(doc.NewText("added"));
    scene->InsertFirstChild(square);
    scene->InsertEndChild(doc.NewComment("end"));
    scene->DeleteChild(scene->FirstChildElement("rect"));

    XMLHandle handle(&doc);
    XMLElement *inner = handle.FirstChildElement("scene").FirstChildElement("group").FirstChildElement("text").ToElement();
    XMLConstHandle constHandle(&doc);
    const XMLNode *first = constHandle.FirstChild().ToNode();

    Census census;
    doc.Accept(&census);
    ShoutingPrinter shout;
    doc.Print(&shout);
    XMLDocument copy;
    doc.DeepCopy(&copy);
    XMLPrinter plain;
    copy.Print(&plain);

    std::printf("%g %s %d %d %d %d %d %d %d\n%s\n%d\n", scale, inner ? inner->GetText() : "-", census.elements,
                census.attributes, census.texts, census.cdata, census.comments, census.declarations, census.unknowns,
                shout.CStr(), first != nullptr && plain.CStrSize() > 0);
    return 0;
}
