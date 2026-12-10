
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* int apply_n<template_total(int)::$_0>(int, template_total(int)::$_0) */

int apply_n<template_total(int)::__0>(int param_1,undefined4 param_2)

{
  int iVar1;
  int local_28;
  int local_24;
  undefined4 local_1c;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  local_24 = 0;
  local_1c = param_2;
  for (local_28 = 0; local_28 < param_1; local_28 = local_28 + 1) {
    iVar1 = template_total(int)::$_0::operator()((__0 *)&local_1c,local_28);
    local_24 = local_24 + iVar1;
  }
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return local_24;
}

