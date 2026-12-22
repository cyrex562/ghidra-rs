
long find_pair(long param_1,uint param_2,int param_3)

{
  long lVar1;
  int iVar2;
  long lVar3;
  ulong uVar4;
  int iVar5;
  int *piVar6;
  long lVar7;
  long lVar8;
  
  lVar1 = -1;
  lVar3 = 1;
  uVar4 = 0;
  do {
    iVar2 = (int)lVar1;
    if (uVar4 == ((ulong)param_2 & ~(long)((int)param_2 >> 0x1f))) break;
    if ((int)(uVar4 + 1) < (int)param_2) {
      lVar7 = (((ulong)param_2 - 2 & 0xffffffff) - uVar4 & 0xffffffff) + 1;
      piVar6 = (int *)(param_1 + uVar4 * 4);
      iVar2 = *(int *)(param_1 + uVar4 * 4);
      lVar8 = lVar3;
      do {
        piVar6 = piVar6 + 1;
        iVar5 = *piVar6 + iVar2;
        if (1000 < iVar5) break;
        if ((iVar2 != *piVar6) && (iVar5 == param_3)) {
          lVar1 = (uVar4 & 0xfffffff) * 0x10 + lVar8;
          break;
        }
        lVar8 = lVar8 + 1;
        lVar7 = lVar7 + -1;
      } while (lVar7 != 0);
    }
    iVar2 = (int)lVar1;
    lVar3 = lVar3 + 1;
    uVar4 = uVar4 + 1;
  } while (iVar2 < 0);
  return (long)iVar2;
}

