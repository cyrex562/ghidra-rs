
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 apply_small(int param_1,undefined4 param_2)

{
  long lVar1;
  undefined4 uVar2;
  undefined4 uStack_24;
  
  lVar1 = ___stack_chk_guard;
  uVar2 = (*(code *)(&small_ops)[param_1 % 3])(CONCAT44(uStack_24,param_2));
  if (___stack_chk_guard - lVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - lVar1);
  }
  return uVar2;
}

