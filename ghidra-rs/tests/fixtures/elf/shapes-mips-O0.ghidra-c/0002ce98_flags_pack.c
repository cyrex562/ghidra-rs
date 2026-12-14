
int flags_pack(uint param_1,uint param_2,uint param_3)

{
  uint uVar1;
  uint uVar2;
  uint local_10;
  usize local_c;
  
  local_c = __stack_chk_guard;
  fastMemset((____u8)&local_10,0,4);
  uVar1 = (param_2 & 7) * 2;
  uVar2 = (param_3 & 0xfff) * 0x10;
  local_10 = local_10 & 0xffff0000 | param_1 & 1 | uVar1 | uVar2;
  if (__stack_chk_guard != local_c) {
                    /* WARNING: Subroutine does not return */
    __chk_fail();
  }
  return (param_1 & 1) + uVar1 + uVar2;
}

