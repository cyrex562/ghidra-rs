
undefined8 FUN_14008a740(longlong *param_1,int *param_2)

{
  longlong lVar1;
  
  if ((param_2 != (int *)0x0) && (0 < (longlong)*param_2)) {
    lVar1 = 0;
    do {
      if ((*(byte *)((longlong)param_2 + lVar1 + 0x1c) & 0x20) != 0) {
        FUN_1400117e0(param_1);
        return 1;
      }
      lVar1 = lVar1 + 0x20;
    } while ((longlong)*param_2 * 0x20 != lVar1);
  }
  return 0;
}

