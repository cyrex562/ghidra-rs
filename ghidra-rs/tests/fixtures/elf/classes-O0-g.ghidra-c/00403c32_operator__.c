
/* DWARF original prototype: int operator[](Vec2 * this, int i) */

int __thiscall Vec2::operator[](Vec2 *this,int i)

{
  int iVar1;
  int i_local;
  Vec2 *this_local;
  
  if (i == 0) {
    iVar1 = this->x;
  }
  else {
    iVar1 = this->y;
  }
  return iVar1;
}

