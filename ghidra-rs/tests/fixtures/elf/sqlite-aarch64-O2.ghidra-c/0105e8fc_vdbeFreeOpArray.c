
void vdbeFreeOpArray(long param_1,undefined8 *param_2,int param_3)

{
  undefined8 *puVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  puVar4 = param_2 + (long)param_3 * 3;
  while (puVar1 = puVar4, puVar4 = puVar1 + -3, param_2 <= puVar4) {
    if (*(char *)((long)puVar1 + -0x17) < -6) {
      freeP4(param_1,(long)*(char *)((long)puVar1 + -0x17),puVar1[-1]);
    }
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,param_2);
      return;
    }
    if (param_2 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (param_2 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (param_2 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0105e998;
        uVar3 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = param_2;
      }
      else {
        uVar3 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = param_2;
      }
      *param_2 = uVar3;
      return;
    }
  }
LAB_0105e998:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(param_2);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0105e9ec. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_2);
  return;
}

