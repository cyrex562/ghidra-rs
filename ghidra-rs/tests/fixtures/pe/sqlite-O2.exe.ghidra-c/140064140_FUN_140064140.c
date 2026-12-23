
int * FUN_140064140(longlong *param_1,int *param_2,int *param_3)

{
  longlong lVar1;
  int iVar2;
  int *piVar3;
  
  if (param_3 != (int *)0x0) {
    piVar3 = FUN_140099fc0(param_1,param_2,*param_3,1);
    if (piVar3 == (int *)0x0) {
      FUN_1400504b0(*param_1,param_3);
    }
    else {
      FUN_1400d2d90((undefined8 *)(piVar3 + 0x1e),(undefined8 *)(param_3 + 2),
                    (longlong)*param_3 * 0x70);
      lVar1 = *param_1;
      if (lVar1 != 0) {
        if (*(longlong *)(lVar1 + 0x300) != 0) {
          FUN_14001cf80(lVar1,(ulonglong)param_3);
          return piVar3;
        }
        if (param_3 < *(int **)(lVar1 + 0x1f0)) {
          if (*(int **)(lVar1 + 0x1e0) <= param_3) {
            *(undefined8 *)param_3 = *(undefined8 *)(lVar1 + 0x1d8);
            *(int **)(lVar1 + 0x1d8) = param_3;
            return piVar3;
          }
          if (*(int **)(lVar1 + 0x1e8) <= param_3) {
            *(undefined8 *)param_3 = *(undefined8 *)(lVar1 + 0x1c8);
            *(int **)(lVar1 + 0x1c8) = param_3;
            return piVar3;
          }
        }
      }
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(param_3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(param_3);
      param_2 = piVar3;
    }
  }
  return param_2;
}

