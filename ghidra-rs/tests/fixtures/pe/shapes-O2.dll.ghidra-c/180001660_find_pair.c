
void find_pair(longlong param_1,uint param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  longlong lVar5;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  longlong lVar9;
  uint uVar10;
  
                    /* 0x1660  11  find_pair */
  uVar8 = 0;
  if (0 < (int)param_2) {
    uVar8 = (ulonglong)param_2;
  }
  iVar4 = -1;
  iVar7 = -1;
  uVar6 = 0;
  lVar9 = param_1;
  uVar10 = param_2;
  do {
    uVar10 = uVar10 - 1;
    lVar9 = lVar9 + 4;
    if (uVar6 == uVar8) {
      return;
    }
    if ((int)(uVar6 + 1) < (int)param_2) {
      iVar2 = *(int *)(param_1 + uVar6 * 4);
      lVar5 = 0;
      do {
        iVar3 = *(int *)(lVar9 + lVar5 * 4);
        iVar1 = iVar3 + iVar2;
        if (1000 < iVar1) break;
        if (iVar1 == param_3 && iVar2 != iVar3) {
          iVar4 = (int)lVar5 - iVar7;
          break;
        }
        lVar5 = lVar5 + 1;
      } while (uVar10 != (uint)lVar5);
    }
    iVar7 = iVar7 + -0x11;
    uVar6 = uVar6 + 1;
    if (-1 < iVar4) {
      return;
    }
  } while( true );
}

