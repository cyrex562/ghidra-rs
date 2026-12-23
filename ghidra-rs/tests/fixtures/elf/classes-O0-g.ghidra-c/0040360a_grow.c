
/* WARNING: Struct "Rect": ignoring overlapping field "w_" */
/* DWARF original prototype: void grow(Rect * this, int d) */

void __thiscall geo::Rect::grow(Rect *this,int d)

{
  int d_local;
  Rect *this_local;
  
  *(int *)&(this->super_Shape).field_0xc = *(int *)&(this->super_Shape).field_0xc + d;
  this->h_ = this->h_ + d;
  return;
}

