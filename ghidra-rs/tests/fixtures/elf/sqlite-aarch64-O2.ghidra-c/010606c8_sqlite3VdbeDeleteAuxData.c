
void sqlite3VdbeDeleteAuxData(long param_1,int *param_2,int param_3,uint param_4)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  int *piVar4;
  
  piVar4 = *(int **)param_2;
  if (piVar4 != (int *)0x0) {
    do {
      if ((param_3 < 0) ||
         (((*piVar4 == param_3 && (uVar1 = piVar4[1], -1 < (int)uVar1)) &&
          ((0x1f < uVar1 || ((param_4 >> (ulong)(uVar1 & 0x1f) & 1) == 0)))))) {
        if (*(code **)(piVar4 + 4) != (code *)0x0) {
          (**(code **)(piVar4 + 4))(*(undefined8 *)(piVar4 + 2));
        }
        *(undefined8 *)param_2 = *(undefined8 *)(piVar4 + 6);
        if (param_1 == 0) {
LAB_010607a0:
          if (sqlite3Config != 0) {
            iVar2 = (*DAT_01118580)(piVar4);
            sqlite3Stat = sqlite3Stat - iVar2;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(piVar4);
        }
        else if (*(long *)(param_1 + 0x2f8) == 0) {
          if (*(int **)(param_1 + 0x1e8) <= piVar4) goto LAB_010607a0;
          if (piVar4 < *(int **)(param_1 + 0x1d8)) {
            if (piVar4 < *(int **)(param_1 + 0x1e0)) goto LAB_010607a0;
            uVar3 = *(undefined8 *)(param_1 + 0x1c0);
            *(int **)(param_1 + 0x1c0) = piVar4;
            *(undefined8 *)piVar4 = uVar3;
          }
          else {
            uVar3 = *(undefined8 *)(param_1 + 0x1d0);
            *(int **)(param_1 + 0x1d0) = piVar4;
            *(undefined8 *)piVar4 = uVar3;
          }
        }
        else {
          measureAllocationSize(param_1,piVar4);
        }
      }
      else {
        param_2 = piVar4 + 6;
      }
      piVar4 = *(int **)param_2;
    } while (piVar4 != (int *)0x0);
  }
  return;
}

