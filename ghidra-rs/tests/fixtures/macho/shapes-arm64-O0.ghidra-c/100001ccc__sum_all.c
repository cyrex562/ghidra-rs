
int _sum_all(int param_1)

{
  int iVar1;
  int local_2c;
  int local_28;
  
  local_28 = 0;
  for (local_2c = 0; local_2c < param_1; local_2c = local_2c + 1) {
    iVar1 = *(int *)register0x00000008;
    register0x00000008 = (BADSPACEBASE *)((long)register0x00000008 + 8);
    local_28 = local_28 + iVar1;
  }
  if (*(long *)PTR____stack_chk_guard_100004008 - *(long *)PTR____stack_chk_guard_100004008 != 0) {
                    /* WARNING: Subroutine does not return */
    ___stack_chk_fail(*(long *)PTR____stack_chk_guard_100004008 -
                      *(long *)PTR____stack_chk_guard_100004008);
  }
  return local_28;
}

