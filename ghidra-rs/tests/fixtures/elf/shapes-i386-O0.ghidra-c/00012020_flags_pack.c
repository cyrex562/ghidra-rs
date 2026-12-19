
uint flags_pack(uint param_1,uint param_2,uint param_3)

{
  int in_GS_OFFSET;
  
  if (*(int *)(in_GS_OFFSET + 0x14) != *(int *)(in_GS_OFFSET + 0x14)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (param_1 & 1) + (param_2 & 7) * 2 | (param_3 & 0xfff) << 4;
}

