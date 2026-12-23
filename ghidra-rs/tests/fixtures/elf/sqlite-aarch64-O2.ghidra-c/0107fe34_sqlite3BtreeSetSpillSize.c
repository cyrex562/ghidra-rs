
int sqlite3BtreeSetSpillSize(long *param_1,int param_2)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  int iVar4;
  long lVar5;
  
  plVar2 = (long *)param_1[1];
  plVar2[1] = *param_1;
  lVar3 = *(long *)(*plVar2 + 0x118);
  if (param_2 != 0) {
    if (param_2 < 0) {
      lVar5 = (long)param_2;
      lVar1 = (long)*(int *)(lVar3 + 0x28) + (long)*(int *)(lVar3 + 0x24);
      param_2 = 0;
      if (lVar1 != 0) {
        param_2 = (int)((lVar5 * -0x400) / lVar1);
      }
    }
    *(int *)(lVar3 + 0x20) = param_2;
  }
  iVar4 = *(int *)(lVar3 + 0x1c);
  if (iVar4 < 0) {
    lVar1 = (long)*(int *)(lVar3 + 0x28) + (long)*(int *)(lVar3 + 0x24);
    lVar5 = 0;
    if (lVar1 != 0) {
      lVar5 = ((long)iVar4 * -0x400) / lVar1;
    }
    if (999999999 < lVar5) {
      lVar5 = 1000000000;
    }
    iVar4 = (int)lVar5;
  }
  if (iVar4 <= *(int *)(lVar3 + 0x20)) {
    iVar4 = *(int *)(lVar3 + 0x20);
  }
  return iVar4;
}

