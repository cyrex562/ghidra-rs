
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* operator_total(int) */

int operator_total(int param_1)

{
  int iVar1;
  ulong uVar2;
  int local_40;
  Vec2 aVStack_38 [8];
  undefined8 local_30;
  Vec2 aVStack_28 [8];
  Vec2 aVStack_20 [8];
  long local_18;
  
  local_18 = ___stack_chk_guard;
  Vec2::Vec2(aVStack_20,param_1,2);
  Vec2::Vec2(aVStack_28,3,param_1 + 4);
  local_30 = Vec2::operator+(aVStack_20,aVStack_28);
  iVar1 = Vec2::operator[]((Vec2 *)&local_30,0);
  local_40 = Vec2::operator[]((Vec2 *)&local_30,1);
  local_40 = iVar1 * 10 + local_40;
  Vec2::Vec2(aVStack_38,param_1 + 3,param_1 + 6);
  uVar2 = Vec2::operator==((Vec2 *)&local_30,aVStack_38);
  if ((uVar2 & 1) != 0) {
    local_40 = local_40 + 1000;
  }
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return local_40;
}

