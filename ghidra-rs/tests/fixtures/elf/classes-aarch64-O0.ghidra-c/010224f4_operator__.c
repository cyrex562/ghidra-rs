
/* Vec2::TEMPNAMEPLACEHOLDERVALUE(Vec2 const&) const */

bool __thiscall Vec2::operator==(Vec2 *this,Vec2 *param_1)

{
  bool bVar1;
  
  bVar1 = false;
  if (*(int *)this == *(int *)param_1) {
    bVar1 = *(int *)(this + 4) == *(int *)(param_1 + 4);
  }
  return bVar1;
}

