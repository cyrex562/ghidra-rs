
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* DWARF original prototype: void ~Rect(Rect * this) */

void __thiscall geo::Rect::~Rect(Rect *this)

{
  Rect *this_local;
  
  (this->super_Shape)._vptr_Shape = (_func_int_varargs **)&PTR__Rect_00409cc8;
  Shape::~Shape(&this->super_Shape);
  return;
}

