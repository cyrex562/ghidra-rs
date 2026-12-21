
int _flags_pack(uint param_1,uint param_2,uint param_3)

{
  uint uVar1;
  uint uVar2;
  uint local_14;
  long local_10;
  
  local_10 = *(long *)PTR____stack_chk_guard_100003008;
  _memset(&local_14,0,4);
  uVar1 = (param_2 & 7) * 2;
  uVar2 = (param_3 & 0xfff) * 0x10;
  local_14 = local_14 & 0xffff0000 | param_1 & 1 | uVar1 | uVar2;
  if (*(long *)PTR____stack_chk_guard_100003008 != local_10) {
                    /* WARNING: Subroutine does not return */
    ___stack_chk_fail();
  }
  return (param_1 & 1) + uVar1 + uVar2;
}

