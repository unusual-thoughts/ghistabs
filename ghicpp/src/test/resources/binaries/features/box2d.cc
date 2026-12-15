// Box2D's shape, joint and contact hierarchies and its callback interfaces, as a program that builds and steps
// a world with every kind of each, and listeners, filters and a debug drawer of its own, sees them.
// project: box2d https://github.com/erincatto/box2d/archive/refs/tags/v2.4.1.tar.gz
// build: for f in src/*/*.cpp; do $CXX $CXXFLAGS -Iinclude -Isrc -c $f -o ${f%.cpp}.o || exit 1; done && ar rcs libbox2d.a src/*/*.o
// cflags: -I$P/include
// libs: $P/libbox2d.a
#include <box2d/box2d.h>
#include <cstdio>

class Contacts : public b2ContactListener {
public:
    void BeginContact(b2Contact *contact) override { ++begun; touching += contact->IsTouching(); }
    void EndContact(b2Contact *) override { ++ended; }
    void PostSolve(b2Contact *, const b2ContactImpulse *impulse) override { peak = b2Max(peak, impulse->normalImpulses[0]); }
    int begun = 0, ended = 0, touching = 0;
    float peak = 0;
};

class NoSelfHits : public b2ContactFilter {
public:
    bool ShouldCollide(b2Fixture *a, b2Fixture *b) override {
        return a->GetBody() != b->GetBody() && b2ContactFilter::ShouldCollide(a, b);
    }
};

class Goodbyes : public b2DestructionListener {
public:
    void SayGoodbye(b2Joint *) override { ++joints; }
    void SayGoodbye(b2Fixture *) override { ++fixtures; }
    int joints = 0, fixtures = 0;
};

class Counting : public b2QueryCallback {
public:
    bool ReportFixture(b2Fixture *) override { ++found; return true; }
    int found = 0;
};

class Nearest : public b2RayCastCallback {
public:
    float ReportFixture(b2Fixture *f, const b2Vec2 &, const b2Vec2 &, float fraction) override {
        hit = f;
        return fraction;
    }
    b2Fixture *hit = nullptr;
};

// Draws nothing; counts what it is asked to draw.
class Tally : public b2Draw {
public:
    void DrawPolygon(const b2Vec2 *, int32 n, const b2Color &) override { calls += n; }
    void DrawSolidPolygon(const b2Vec2 *, int32 n, const b2Color &) override { calls += n; }
    void DrawCircle(const b2Vec2 &, float, const b2Color &) override { ++calls; }
    void DrawSolidCircle(const b2Vec2 &, float, const b2Vec2 &, const b2Color &) override { ++calls; }
    void DrawSegment(const b2Vec2 &, const b2Vec2 &, const b2Color &) override { ++calls; }
    void DrawTransform(const b2Transform &) override { ++calls; }
    void DrawPoint(const b2Vec2 &, float, const b2Color &) override { ++calls; }
    int calls = 0;
};

static b2Body *dynamic(b2World &world, float x, float y, const b2Shape &shape) {
    b2BodyDef def;
    def.type = b2_dynamicBody;
    def.position.Set(x, y);
    b2Body *body = world.CreateBody(&def);
    body->CreateFixture(&shape, 1.0f);
    return body;
}

int main() {
    b2World world(b2Vec2(0.0f, -10.0f));
    Contacts contacts;
    NoSelfHits filter;
    Goodbyes goodbyes;
    Tally tally;
    tally.SetFlags(b2Draw::e_shapeBit | b2Draw::e_jointBit | b2Draw::e_aabbBit);
    world.SetContactListener(&contacts);
    world.SetContactFilter(&filter);
    world.SetDestructionListener(&goodbyes);
    world.SetDebugDraw(&tally);

    b2BodyDef groundDef;
    b2Body *ground = world.CreateBody(&groundDef);
    b2EdgeShape edge;
    edge.SetTwoSided(b2Vec2(-40.0f, 0.0f), b2Vec2(40.0f, 0.0f));
    ground->CreateFixture(&edge, 0.0f);
    b2Vec2 hill[4] = {b2Vec2(-20, 0), b2Vec2(-10, 2), b2Vec2(0, 1), b2Vec2(10, 3)};
    b2ChainShape chain;
    chain.CreateChain(hill, 4, b2Vec2(-25, 0), b2Vec2(15, 3));
    ground->CreateFixture(&chain, 0.0f);

    b2PolygonShape box;
    box.SetAsBox(0.5f, 0.5f);
    b2CircleShape ball;
    ball.m_radius = 0.5f;
    b2Body *a = dynamic(world, 0, 4, box), *b = dynamic(world, 2, 4, ball), *c = dynamic(world, 4, 4, box);
    b2Body *d = dynamic(world, 6, 4, ball), *e = dynamic(world, 8, 4, box), *f = dynamic(world, 10, 4, ball);

    b2RevoluteJointDef revolute;
    revolute.Initialize(ground, a, b2Vec2(0, 5));
    revolute.enableMotor = true;
    revolute.maxMotorTorque = 10;
    b2Joint *hinge = world.CreateJoint(&revolute);
    b2PrismaticJointDef prismatic;
    prismatic.Initialize(ground, b, b2Vec2(2, 4), b2Vec2(1, 0));
    b2Joint *slider = world.CreateJoint(&prismatic);
    b2DistanceJointDef distance;
    distance.Initialize(a, b, a->GetPosition(), b->GetPosition());
    world.CreateJoint(&distance);
    b2WeldJointDef weld;
    weld.Initialize(b, c, b2Vec2(3, 4));
    world.CreateJoint(&weld);
    b2WheelJointDef wheel;
    wheel.Initialize(c, d, d->GetPosition(), b2Vec2(0, 1));
    world.CreateJoint(&wheel);
    b2PulleyJointDef pulley;
    pulley.Initialize(d, e, b2Vec2(6, 8), b2Vec2(8, 8), d->GetPosition(), e->GetPosition(), 1.0f);
    world.CreateJoint(&pulley);
    b2GearJointDef gear;
    gear.bodyA = a;
    gear.bodyB = b;
    gear.joint1 = hinge;
    gear.joint2 = slider;
    gear.ratio = 2.0f;
    world.CreateJoint(&gear);
    b2MotorJointDef motor;
    motor.Initialize(e, f);
    world.CreateJoint(&motor);
    b2FrictionJointDef friction;
    friction.Initialize(ground, f, f->GetPosition());
    world.CreateJoint(&friction);
    b2MouseJointDef mouse;
    mouse.bodyA = ground;
    mouse.bodyB = f;
    mouse.target = f->GetPosition();
    mouse.maxForce = 100;
    b2Joint *drag = world.CreateJoint(&mouse);

    for (int i = 0; i < 120; ++i) world.Step(1.0f / 60.0f, 8, 3);
    world.DebugDraw();

    Counting counting;
    b2AABB area;
    area.lowerBound.Set(-5, -1);
    area.upperBound.Set(15, 10);
    world.QueryAABB(&counting, area);
    Nearest nearest;
    world.RayCast(&nearest, b2Vec2(-30, 1), b2Vec2(30, 1));
    world.DestroyJoint(drag);
    world.DestroyBody(c);

    std::printf("%d %d %d %.2f %d %d %d %d %d\n", contacts.begun, contacts.ended, contacts.touching, contacts.peak,
                counting.found, nearest.hit != nullptr, goodbyes.joints, goodbyes.fixtures, tally.calls);
    return 0;
}
