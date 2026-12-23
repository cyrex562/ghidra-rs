
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: int perimeter(Circle * this) */

int __thiscall geo::Circle::perimeter(Circle *this)

{
  Circle *this_local;
  
  return *(int *)&(this->super_Shape).field_0xc * 6;
}

