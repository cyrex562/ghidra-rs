
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* DWARF original prototype: int area(Rect * this) */

int __thiscall geo::Rect::area(Rect *this)

{
  return *(int *)&(this->super_Shape).field_0xc * this->h_;
}

