
undefined1 * FUN_1000db38(undefined1 *param_1)

{
  uint uVar1;
  undefined1 local_18 [4];
  undefined1 local_14 [4];
  double local_10;
  
  uVar1 = (uint)param_1 & 0x7fffffff;
  if (uVar1 < 0x3f490fdb) {
    if (0x397fffff < uVar1) {
      return param_1;
    }
    if (uVar1 < 0x800000) {
      return local_18;
    }
    return local_14;
  }
  if (uVar1 < 0x407b53d2) {
    if (0x4016cbe3 < uVar1) {
switchD_1000dc56_caseD_2:
      return param_1;
    }
    if ((int)param_1 < 0) {
      return param_1;
    }
  }
  else if (uVar1 < 0x40e231d6) {
    if (0x40afeddf < uVar1) {
switchD_1000dc56_caseD_0:
      return param_1;
    }
    if (-1 < (int)param_1) {
      return param_1;
    }
  }
  else {
    if ((undefined1 *)0xfe < (undefined1 *)(uVar1 >> 0x17)) {
      return (undefined1 *)(uVar1 >> 0x17);
    }
    uVar1 = FUN_10005f98((float)param_1,&local_10);
    param_1 = (undefined1 *)(uVar1 & 3);
    switch(param_1) {
    case (undefined1 *)0x0:
      goto switchD_1000dc56_caseD_0;
    case (undefined1 *)0x2:
      goto switchD_1000dc56_caseD_2;
    case (undefined1 *)0x3:
      return param_1;
    }
  }
  return param_1;
}

