
uint flags_pack(uint param_1,uint param_2,uint param_3)

{
  int unaff__r2;
  
  if (*(int *)(unaff__r2 + -0x7008) != *(int *)(unaff__r2 + -0x7008)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (param_3 & 0xfff) << 4 | (param_2 & 7) << 1 | param_1 & 1;
}

