
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* WARNING: Struct "Square": ignoring overlapping field "side_" */
/* DWARF original prototype: void Square(Square * this, int id, int side) */

void __thiscall geo::Square::Square(Square *this,int id,int side)

{
  int side_local;
  int id_local;
  Square *this_local;
  
  Rect::Rect(&this->super_Rect,id,side,side);
  (this->super_Rect).super_Shape._vptr_Shape = (_func_int_varargs **)&PTR__Square_00409c90;
  *(int *)&(this->super_Rect).field_0x14 = side;
  return;
}

