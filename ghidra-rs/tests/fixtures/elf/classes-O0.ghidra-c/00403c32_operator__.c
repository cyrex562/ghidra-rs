
/* Vec2::operator[](int) const */

undefined4 __thiscall Vec2::operator[](Vec2 *this,int param_1)

{
  undefined4 uVar1;
  
  if (param_1 == 0) {
    uVar1 = *(undefined4 *)this;
  }
  else {
    uVar1 = *(undefined4 *)(this + 4);
  }
  return uVar1;
}

