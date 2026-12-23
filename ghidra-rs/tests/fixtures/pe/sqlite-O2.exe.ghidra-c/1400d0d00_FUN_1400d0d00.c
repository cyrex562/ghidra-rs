
int FUN_1400d0d00(undefined8 param_1,int param_2,longlong param_3,int param_4,longlong param_5)

{
  int iVar1;
  int iVar2;
  int iVar3;
  longlong lVar4;
  longlong lVar5;
  
  iVar1 = 0;
  lVar4 = 0;
  if (param_2 != 0) {
    lVar4 = (longlong)param_2;
    do {
      if (*(char *)(param_3 + -1 + lVar4) != ' ') goto LAB_1400d0d31;
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
    lVar4 = 0;
  }
LAB_1400d0d31:
  if (param_4 != 0) {
    lVar5 = (longlong)param_4;
    do {
      if (*(char *)(param_5 + -1 + lVar5) != ' ') {
        iVar1 = (int)lVar5;
        break;
      }
      lVar5 = lVar5 + -1;
    } while (lVar5 != 0);
  }
  iVar3 = (int)lVar4;
  iVar2 = iVar1;
  if (iVar3 < iVar1) {
    iVar2 = iVar3;
  }
  iVar2 = FUN_1400d1db0(param_3,param_5,(longlong)iVar2);
  if (iVar2 == 0) {
    iVar2 = iVar3 - iVar1;
  }
  return iVar2;
}

