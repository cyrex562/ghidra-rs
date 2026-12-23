
uint FUN_140017f70(longlong *param_1,byte *param_2,int param_3,uint param_4,undefined8 param_5,
                  longlong param_6,longlong param_7,longlong param_8,longlong param_9,
                  longlong param_10,undefined *param_11)

{
  uint uVar1;
  int iVar2;
  int *piVar3;
  
  if (param_11 == (undefined *)0x0) {
    uVar1 = FUN_1400183a0(param_1,param_2,param_3,param_4,param_5,param_6,param_7,param_8,param_9,
                          param_10,(int *)0x0);
  }
  else {
    piVar3 = (int *)FUN_140002c10(0x18);
    if (piVar3 == (int *)0x0) {
      if ((*(char *)((longlong)param_1 + 99) == '\0') &&
         (*(char *)((longlong)param_1 + 100) == '\0')) {
        *(undefined1 *)((longlong)param_1 + 99) = 1;
        if (0 < *(int *)((longlong)param_1 + 0xe4)) {
          *(undefined4 *)(param_1 + 0x33) = 1;
        }
        *(int *)(param_1 + 0x34) = (int)param_1[0x34] + 1;
        *(undefined2 *)((longlong)param_1 + 0x1a4) = 0;
        if (param_1[0x2c] != 0) {
          *(undefined4 *)(param_1[0x2c] + 0x18) = 7;
        }
      }
      (*(code *)param_11)(param_5);
      uVar1 = 1;
      goto LAB_140018112;
    }
    *piVar3 = 0;
    *(undefined **)(piVar3 + 2) = param_11;
    *(undefined8 *)(piVar3 + 4) = param_5;
    uVar1 = FUN_1400183a0(param_1,param_2,param_3,param_4,param_5,param_6,param_7,param_8,param_9,
                          param_10,piVar3);
    if (*piVar3 == 0) {
      (*(code *)param_11)(param_5);
      if (DAT_14011ca28 != 0) {
        iVar2 = (*DAT_14011ca60)(piVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(piVar3);
    }
  }
  if ((uVar1 == 0) && (*(char *)((longlong)param_1 + 99) == '\0')) {
    return 0;
  }
LAB_140018112:
  uVar1 = FUN_1400303b0(param_1,uVar1);
  return uVar1;
}

