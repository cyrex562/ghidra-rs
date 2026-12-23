
undefined1 * FUN_004191f0(undefined1 *param_1)

{
  uint uVar1;
  undefined1 local_14 [4];
  double local_10;
  
  uVar1 = (uint)param_1 & 0x7fffffff;
  if (uVar1 < 0x3f490fdb) {
    if (uVar1 < 0x39800000) {
      return local_14;
    }
    return param_1;
  }
  if (uVar1 < 0x407b53d2) {
    if (0x4016cbe3 < uVar1) {
switchD_004192d8_caseD_2:
      return param_1;
    }
switchD_004192d8_caseD_3:
    return param_1;
  }
  if (uVar1 < 0x40e231d6) {
    if (uVar1 < 0x40afede0) {
      return param_1;
    }
  }
  else {
    if ((undefined1 *)0xfe < (undefined1 *)(uVar1 >> 0x17)) {
      return (undefined1 *)(uVar1 >> 0x17);
    }
    uVar1 = FUN_004059c8((float)param_1,&local_10);
    param_1 = (undefined1 *)(uVar1 & 3);
    switch(param_1) {
    case (undefined1 *)0x1:
      return param_1;
    case (undefined1 *)0x2:
      goto switchD_004192d8_caseD_2;
    case (undefined1 *)0x3:
      goto switchD_004192d8_caseD_3;
    }
  }
  return param_1;
}

