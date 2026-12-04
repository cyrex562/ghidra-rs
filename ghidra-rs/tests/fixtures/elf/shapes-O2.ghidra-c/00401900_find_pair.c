
int find_pair(long param_1,uint param_2,int param_3)

{
  int iVar1;
  int iVar2;
  ulong uVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  
  if ((int)param_2 < 1) {
    return -1;
  }
  uVar5 = 1;
  lVar6 = 0;
  lVar4 = -4;
  if ((ulong)param_2 != 1) {
    do {
      uVar3 = uVar5;
      do {
        iVar2 = *(int *)(lVar6 + lVar4 + param_1 + 4 + uVar3 * 4);
        iVar1 = *(int *)(param_1 + lVar6) + iVar2;
        if (1000 < iVar1) break;
        if ((*(int *)(param_1 + lVar6) != iVar2) && (iVar1 == param_3)) {
          return ((int)uVar5 + -1) * 0x10 + (int)uVar3;
        }
        uVar3 = uVar3 + 1;
      } while ((int)uVar3 < (int)param_2);
      uVar5 = uVar5 + 1;
      lVar6 = lVar6 + 4;
      lVar4 = lVar4 + -4;
    } while (uVar5 != param_2);
  }
  return -1;
}

