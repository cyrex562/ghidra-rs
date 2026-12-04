// classes.cpp: the third end-to-end fixture of ghidra-rs, an original C++ program. Where funcs.c and
// shapes.c exercise C shapes, this one exercises what C++ adds: virtual dispatch (vtables, RTTI),
// multiple inheritance, constructors and destructors, templates, namespaces and overloading, operators,
// lambdas, new/delete, exceptions, dynamic_cast and typeid, static members, and a little of the STL.
//
// The program is deterministic and its result depends on argc, so the optimizer cannot fold it away.
// Built by build.sh (elf/) and ../pe/build.sh; see README.md.
#include <cstdio>
#include <cstring>
#include <string>
#include <typeinfo>
#include <vector>

namespace geo {

// An abstract base: two pure virtuals, a virtual destructor, a static member and a const method.
class Shape {
public:
    explicit Shape(int id) : id_(id) { ++live_count; }
    virtual ~Shape() { --live_count; }
    virtual int area() const = 0;
    virtual int perimeter() const = 0;
    virtual const char *kind() const { return "shape"; }
    int id() const { return id_; }
    static int live() { return live_count; }

private:
    int id_;
    static int live_count;
};

int Shape::live_count = 0;

class Rect : public Shape {
public:
    Rect(int id, int w, int h) : Shape(id), w_(w), h_(h) {}
    int area() const override { return w_ * h_; }
    int perimeter() const override { return 2 * (w_ + h_); }
    const char *kind() const override { return "rect"; }
    void grow(int d) { w_ += d; h_ += d; }

private:
    int w_, h_;
};

class Square : public Rect {
public:
    Square(int id, int side) : Rect(id, side, side), side_(side) {}
    const char *kind() const override { return "square"; }
    int side() const { return side_; }

private:
    int side_;
};

class Circle : public Shape {
public:
    Circle(int id, int r) : Shape(id), r_(r) {}
    int area() const override { return 3 * r_ * r_; }
    int perimeter() const override { return 6 * r_; }
    const char *kind() const override { return "circle"; }

private:
    int r_;
};

// Overloaded free functions in a namespace.
int scale(int v) { return v * 3; }
int scale(int v, int by) { return v * by; }
long scale(long v) { return v * 5; }

}  // namespace geo

// Two polymorphic bases, one derived class.
class Named {
public:
    explicit Named(const char *name) : name_(name) {}
    virtual ~Named() {}
    virtual const char *name() const { return name_; }

private:
    const char *name_;
};

class Counted {
public:
    Counted() : count_(0) {}
    virtual ~Counted() {}
    virtual int bump(int by) { count_ += by; return count_; }
    int count() const { return count_; }

private:
    int count_;
};

class Widget : public Named, public Counted {
public:
    Widget(const char *name, int seed) : Named(name), Counted(), seed_(seed), tag_(seed * 7) {}
    ~Widget() override { seed_ = -1; }
    const char *name() const override { return seed_ > 0 ? Named::name() : "dead"; }
    int bump(int by) override { return Counted::bump(by + seed_); }
    int tag() const { return tag_; }

private:
    int seed_;
    int tag_;
};

// A class that owns member objects with their own constructors and destructors.
class Pair {
public:
    Pair(int a, int b) : left_(1, a, a + 1), right_(2, b) {}
    int total() const { return left_.area() + right_.area(); }

private:
    geo::Rect left_;
    geo::Circle right_;
};

// A value type with operators.
struct Vec2 {
    int x, y;
    Vec2(int ax, int ay) : x(ax), y(ay) {}
    Vec2 operator+(const Vec2 &o) const { return Vec2(x + o.x, y + o.y); }
    bool operator==(const Vec2 &o) const { return x == o.x && y == o.y; }
    int operator[](int i) const { return i == 0 ? x : y; }
};

// A class template, instantiated with int and long.
template <typename T>
class Stack {
public:
    explicit Stack(int capacity) : data_(new T[capacity]), cap_(capacity), len_(0) {}
    ~Stack() { delete[] data_; }
    bool push(T v) {
        if (len_ == cap_) return false;
        data_[len_++] = v;
        return true;
    }
    T pop() { return len_ > 0 ? data_[--len_] : T(); }
    int size() const { return len_; }
    T sum() const {
        T s = T();
        for (int i = 0; i < len_; ++i) s += data_[i];
        return s;
    }

private:
    T *data_;
    int cap_;
    int len_;
};

// A function template, and a function that takes a lambda through a template parameter.
template <typename T>
T clamp_to(T v, T lo, T hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

template <typename F>
int apply_n(int n, F f) {
    int acc = 0;
    for (int i = 0; i < n; ++i) acc += f(i);
    return acc;
}

// A custom exception class, thrown and caught by reference, with a rethrow.
class Failure {
public:
    Failure(int code, const char *what) : code_(code), what_(what) {}
    int code() const { return code_; }
    const char *what() const { return what_; }

private:
    int code_;
    const char *what_;
};

static int risky(int v) {
    if (v % 5 == 4) throw Failure(v, "risky");
    return v * 2;
}

static int guarded(int v) {
    try {
        return risky(v);
    } catch (const Failure &f) {
        if (f.code() > 100) throw;
        return -f.code();
    }
}

static int outer(int v) {
    try {
        return guarded(v);
    } catch (Failure &f) {
        return f.code() + 1000;
    }
}

// dynamic_cast and typeid.
static int classify(const geo::Shape *s) {
    if (const geo::Square *sq = dynamic_cast<const geo::Square *>(s)) return 100 + sq->side();
    if (dynamic_cast<const geo::Rect *>(s)) return 200;
    if (dynamic_cast<const geo::Circle *>(s)) return 300;
    return 0;
}

static size_t type_name_len(const geo::Shape &s) {
    return std::strlen(typeid(s).name());
}

// new/delete and new[]/delete[], plus references.
static int heap_sum(int n) {
    int *buf = new int[n];
    for (int i = 0; i < n; ++i) buf[i] = i * i;
    int total = 0;
    for (int i = 0; i < n; ++i) total += buf[i];
    delete[] buf;
    return total;
}

static void swap_ref(int &a, int &b) {
    int t = a;
    a = b;
    b = t;
}

static int widget_total(int seed) {
    Widget *w = new Widget("gadget", seed);
    Named *n = w;
    Counted *c = w;
    int r = c->bump(2) + c->bump(3) + static_cast<int>(std::strlen(n->name())) + w->tag();
    delete c;  // through the second base's virtual destructor
    return r;
}

static int shape_total(int argc) {
    geo::Shape *shapes[3];
    shapes[0] = new geo::Rect(10, argc + 2, 3);
    shapes[1] = new geo::Square(11, argc + 1);
    shapes[2] = new geo::Circle(12, argc);
    int total = 0;
    for (int i = 0; i < 3; ++i) total += shapes[i]->area() + shapes[i]->perimeter() + classify(shapes[i]);
    total += static_cast<int>(type_name_len(*shapes[1]));
    static_cast<geo::Rect *>(shapes[0])->grow(argc);
    total += shapes[0]->area() + geo::Shape::live();
    for (int i = 0; i < 3; ++i) delete shapes[i];
    return total + geo::Shape::live();
}

static int stack_total(int argc) {
    Stack<int> si(8);
    Stack<long long> sl(4);
    for (int i = 0; i < argc + 5; ++i) si.push(i * 3);
    for (int i = 0; i < 6; ++i) sl.push(static_cast<long long>(i) << 33);
    int popped = si.pop() + si.pop();
    return si.sum() + popped + si.size() + static_cast<int>(sl.sum() >> 32) + static_cast<int>(sl.size());
}

static int operator_total(int argc) {
    Vec2 a(argc, 2), b(3, argc + 4);
    Vec2 c = a + b;
    int r = c[0] * 10 + c[1];
    if (c == Vec2(argc + 3, argc + 6)) r += 1000;
    return r;
}

static int template_total(int argc) {
    int bias = argc * 2;
    int viaLambda = apply_n(argc + 3, [bias](int i) { return i * i + bias; });
    return clamp_to(viaLambda, 5, 60) + static_cast<int>(clamp_to<long>(argc * 100L, 50L, 250L));
}

static int namespace_total(int argc) {
    return geo::scale(argc) + geo::scale(argc, 4) + static_cast<int>(geo::scale(static_cast<long>(argc)));
}

static int exception_total(int argc) {
    int r = 0;
    for (int i = argc; i < argc + 6; ++i) r += outer(i);
    try {
        r += guarded(argc * 200 + 104);
    } catch (const Failure &f) {
        r += f.code();
    }
    return r;
}

// The one std::string and one std::vector use.
static std::string describe(int argc) {
    std::string s = "n=";
    s += std::to_string(argc);
    return s;
}

static int vector_total(int argc) {
    std::vector<int> v;
    for (int i = 0; i < argc + 4; ++i) v.push_back(i * 5);
    int total = 0;
    for (std::size_t i = 0; i < v.size(); ++i) total += v[i];
    return total;
}

int main(int argc, char **argv) {
    (void)argv;
    int x = argc, y = argc + 10;
    swap_ref(x, y);
    Pair p(argc, argc + 1);
    std::string d = describe(argc);
    int total = shape_total(argc) + stack_total(argc) + operator_total(argc) + template_total(argc) + namespace_total(argc) +
                exception_total(argc) + heap_sum(argc + 3) + widget_total(argc) + vector_total(argc) + p.total() + x - y +
                static_cast<int>(d.size());
    std::printf("%s total=%d live=%d\n", d.c_str(), total, geo::Shape::live());
    return total & 0x7f;
}
