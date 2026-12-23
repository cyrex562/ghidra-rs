
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: int area(Circle * this) */

int __thiscall geo::Circle::area(Circle *this)

{
  Circle *this_local;
  
  return *(int *)&(this->super_Shape).field_0xc * *(int *)&(this->super_Shape).field_0xc * 3;
}

