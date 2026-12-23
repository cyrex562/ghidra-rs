
void FUN_140031820(longlong param_1,int *param_2,int param_3,uint param_4)

{
  uint uVar1;
  int iVar2;
  int *piVar3;
  
  piVar3 = *(int **)param_2;
  if (piVar3 != (int *)0x0) {
    do {
      if ((param_3 < 0) ||
         (((*piVar3 == param_3 && (uVar1 = piVar3[1], -1 < (int)uVar1)) &&
          ((0x1f < uVar1 || ((param_4 >> (uVar1 & 0x1f) & 1) == 0)))))) {
        if (*(code **)(piVar3 + 4) != (code *)0x0) {
          (**(code **)(piVar3 + 4))(*(undefined8 *)(piVar3 + 2));
        }
        *(undefined8 *)param_2 = *(undefined8 *)(piVar3 + 6);
        if (param_1 == 0) {
LAB_1400318d0:
          if (DAT_14011ca28 != 0) {
            iVar2 = (*DAT_14011ca60)(piVar3);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(piVar3);
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(int **)(param_1 + 0x1f0) <= piVar3) goto LAB_1400318d0;
          if (piVar3 < *(int **)(param_1 + 0x1e0)) {
            if (piVar3 < *(int **)(param_1 + 0x1e8)) goto LAB_1400318d0;
            *(undefined8 *)piVar3 = *(undefined8 *)(param_1 + 0x1c8);
            *(int **)(param_1 + 0x1c8) = piVar3;
          }
          else {
            *(undefined8 *)piVar3 = *(undefined8 *)(param_1 + 0x1d8);
            *(int **)(param_1 + 0x1d8) = piVar3;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)piVar3);
        }
      }
      else {
        param_2 = piVar3 + 6;
      }
      piVar3 = *(int **)param_2;
    } while (piVar3 != (int *)0x0);
  }
  return;
}

