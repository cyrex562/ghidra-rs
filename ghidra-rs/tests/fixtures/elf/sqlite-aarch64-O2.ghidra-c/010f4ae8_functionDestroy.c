
void functionDestroy(long param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  int *piVar3;
  
  piVar3 = *(int **)(param_2 + 0x40);
  if ((piVar3 == (int *)0x0) || (iVar1 = *piVar3, *piVar3 = iVar1 + -1, iVar1 + -1 != 0)) {
    return;
  }
  (**(code **)(piVar3 + 2))(*(undefined8 *)(piVar3 + 4));
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,piVar3);
      return;
    }
    if (piVar3 < *(int **)(param_1 + 0x1e8)) {
      if (piVar3 < *(int **)(param_1 + 0x1d8)) {
        if (piVar3 < *(int **)(param_1 + 0x1e0)) goto LAB_010f4b6c;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(int **)(param_1 + 0x1c0) = piVar3;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(int **)(param_1 + 0x1d0) = piVar3;
      }
      *(undefined8 *)piVar3 = uVar2;
      return;
    }
  }
LAB_010f4b6c:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(piVar3);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010f4bbc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(piVar3);
  return;
}

