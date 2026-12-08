
undefined8 * FUN_140001590(undefined8 *param_1,ulonglong param_2)

{
  *param_1 = Counted::vftable;
  if ((param_2 & 1) != 0) {
    free(param_1);
  }
  return param_1;
}

