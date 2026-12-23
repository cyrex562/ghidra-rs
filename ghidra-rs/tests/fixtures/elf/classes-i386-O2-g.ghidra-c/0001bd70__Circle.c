
/* DWARF original prototype: void ~Circle(Circle * this) */

void __thiscall geo::Circle::~Circle(Circle *this)

{
  Shape::live_count = Shape::live_count + -1;
  operator_delete(this,0xc);
  return;
}

