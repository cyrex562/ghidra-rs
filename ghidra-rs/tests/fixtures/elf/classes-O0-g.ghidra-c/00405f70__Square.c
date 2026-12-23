
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* WARNING: Struct "Square": ignoring overlapping field "side_" */
/* DWARF original prototype: void ~Square(Square * this) */

void __thiscall geo::Square::~Square(Square *this)

{
  Square *this_local;
  
  (this->super_Rect).super_Shape._vptr_Shape = (_func_int_varargs **)&PTR__Square_00409c90;
  Rect::~Rect(&this->super_Rect);
  return;
}

