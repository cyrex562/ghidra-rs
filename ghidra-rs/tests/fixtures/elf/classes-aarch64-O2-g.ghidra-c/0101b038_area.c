
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: int area(Circle * this) */

int __thiscall geo::Circle::area(Circle *this)

{
  int iVar1;
  
  iVar1 = *(int *)&(this->super_Shape).field_0xc;
  return iVar1 * iVar1 * 3;
}

