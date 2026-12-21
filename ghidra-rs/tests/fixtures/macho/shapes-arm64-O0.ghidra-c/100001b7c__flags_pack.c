
int _flags_pack(uint param_1,uint param_2,uint param_3)

{
  if (*(long *)PTR____stack_chk_guard_100004008 - *(long *)PTR____stack_chk_guard_100004008 != 0) {
                    /* WARNING: Subroutine does not return */
    ___stack_chk_fail(*(long *)PTR____stack_chk_guard_100004008 -
                      *(long *)PTR____stack_chk_guard_100004008);
  }
  return (param_1 & 1) + (param_2 & 7) * 2 + (param_3 & 0xfff) * 0x10;
}

