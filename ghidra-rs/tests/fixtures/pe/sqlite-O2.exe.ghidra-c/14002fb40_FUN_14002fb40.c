
void FUN_14002fb40(longlong param_1,undefined8 *param_2,int param_3)

{
  undefined8 *puVar1;
  int iVar2;
  undefined8 *puVar3;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  puVar3 = param_2 + (longlong)param_3 * 3;
  while (puVar1 = puVar3, puVar3 = puVar1 + -3, param_2 <= puVar3) {
    if (*(char *)((longlong)puVar1 + -0x17) < -6) {
      FUN_14002fc30(param_1,(int)*(char *)((longlong)puVar1 + -0x17),(longlong *)puVar1[-1]);
    }
  }
  if (param_1 != 0) {
    if (*(longlong *)(param_1 + 0x300) != 0) {
      FUN_14001cf80(param_1,(ulonglong)param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_14002fbcd;
        *param_2 = *(undefined8 *)(param_1 + 0x1c8);
        *(undefined8 **)(param_1 + 0x1c8) = param_2;
      }
      else {
        *param_2 = *(undefined8 *)(param_1 + 0x1d8);
        *(undefined8 **)(param_1 + 0x1d8) = param_2;
      }
      return;
    }
  }
LAB_14002fbcd:
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014002fbfb. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_2);
  return;
}

