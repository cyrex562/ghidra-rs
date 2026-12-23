
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* DWARF original prototype: int area(Rect * this) */

int __thiscall geo::Rect::area(Rect *this)

{
  Rect *this_local;
  
  return this->h_ * *(int *)&(this->super_Shape).field_0xc;
}

