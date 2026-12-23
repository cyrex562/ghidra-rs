
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: void ~Circle(Circle * this) */

void __thiscall geo::Circle::~Circle(Circle *this)

{
  Circle *this_local;
  
  (this->super_Shape)._vptr_Shape = (_func_int_varargs **)&PTR__Circle_00409c58;
  Shape::~Shape(&this->super_Shape);
  return;
}

