
undefined8 * FUN_140001670(undefined8 *param_1,ulonglong param_2)

{
  *(undefined4 *)(param_1 + 4) = 0xffffffff;
  param_1[2] = Counted::vftable;
  *param_1 = Named::vftable;
  if ((param_2 & 1) != 0) {
    free(param_1);
  }
  return param_1;
}

