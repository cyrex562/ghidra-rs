
/* Vec2::operator[](int) const */

undefined4 __thiscall Vec2::operator[](Vec2 *this,int param_1)

{
  undefined4 local_1c;
  
  if (param_1 == 0) {
    local_1c = *(undefined4 *)this;
  }
  else {
    local_1c = *(undefined4 *)(this + 4);
  }
  return local_1c;
}

