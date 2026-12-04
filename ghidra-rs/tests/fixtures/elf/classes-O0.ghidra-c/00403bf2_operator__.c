
/* Vec2::TEMPNAMEPLACEHOLDERVALUE(Vec2 const&) const */

undefined8 __thiscall Vec2::operator==(Vec2 *this,Vec2 *param_1)

{
  undefined8 uVar1;
  
  if ((*(int *)this == *(int *)param_1) && (*(int *)(this + 4) == *(int *)(param_1 + 4))) {
    uVar1 = 1;
  }
  else {
    uVar1 = 0;
  }
  return uVar1;
}

