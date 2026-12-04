
/* operator_total(int) */

int operator_total(int param_1)

{
  char cVar1;
  int iVar2;
  long in_FS_OFFSET;
  int local_44;
  Vec2 local_40 [8];
  Vec2 local_38 [8];
  undefined8 local_30;
  Vec2 local_28 [8];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  Vec2::Vec2(local_40,param_1,2);
  Vec2::Vec2(local_38,3,param_1 + 4);
  local_30 = Vec2::operator+(local_40,local_38);
  iVar2 = Vec2::operator[]((Vec2 *)&local_30,0);
  local_44 = Vec2::operator[]((Vec2 *)&local_30,1);
  local_44 = local_44 + iVar2 * 10;
  Vec2::Vec2(local_28,param_1 + 3,param_1 + 6);
  cVar1 = Vec2::operator==((Vec2 *)&local_30,local_28);
  if (cVar1 != '\0') {
    local_44 = local_44 + 1000;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_44;
}

