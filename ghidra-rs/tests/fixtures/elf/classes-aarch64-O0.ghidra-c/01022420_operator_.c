
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* Vec2::TEMPNAMEPLACEHOLDERVALUE(Vec2 const&) const */

undefined8 __thiscall Vec2::operator+(Vec2 *this,Vec2 *param_1)

{
  undefined8 local_20;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  Vec2((Vec2 *)&local_20,*(int *)this + *(int *)param_1,*(int *)(this + 4) + *(int *)(param_1 + 4));
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return local_20;
}

