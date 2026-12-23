
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* DWARF original prototype: int perimeter(Rect * this) */

int __thiscall geo::Rect::perimeter(Rect *this)

{
  return (*(int *)&(this->super_Shape).field_0xc + this->h_) * 2;
}

