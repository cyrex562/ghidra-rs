
/* DWARF original prototype: void ~Shape(Shape * this) */

void __thiscall geo::Shape::~Shape(Shape *this)

{
  Shape *this_local;
  
  ~Shape(this);
  operator_delete(this,0x10);
  return;
}

