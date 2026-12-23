
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: int total(Pair * this) */

int __thiscall Pair::total(Pair *this)

{
  int iVar1;
  int iVar2;
  Pair *this_local;
  
  iVar1 = geo::Rect::area(&this->left_);
  iVar2 = geo::Circle::area(&this->right_);
  return iVar2 + iVar1;
}

