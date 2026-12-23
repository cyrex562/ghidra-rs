
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: void ~Circle(Circle * this) */

void __thiscall geo::Circle::~Circle(Circle *this)

{
  Circle *this_local;
  
  ~Circle(this);
  operator_delete(this,0x10);
  return;
}

