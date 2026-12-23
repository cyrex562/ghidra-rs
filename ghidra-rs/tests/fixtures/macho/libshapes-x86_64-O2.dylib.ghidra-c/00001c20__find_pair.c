
void _find_pair(long param_1,uint param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  ulong uVar4;
  int iVar5;
  long lVar6;
  long lVar7;
  uint uVar8;
  ulong uVar9;
  int iVar10;
  
  uVar4 = 0;
  if (0 < (int)param_2) {
    uVar4 = (ulong)param_2;
  }
  iVar5 = -1;
  iVar10 = -1;
  uVar9 = 0;
  lVar7 = param_1;
  uVar8 = param_2;
  do {
    uVar8 = uVar8 - 1;
    lVar7 = lVar7 + 4;
    if (uVar9 == uVar4) {
      return;
    }
    if ((int)(uVar9 + 1) < (int)param_2) {
      iVar2 = *(int *)(param_1 + uVar9 * 4);
      lVar6 = 0;
      do {
        iVar3 = *(int *)(lVar7 + lVar6 * 4);
        iVar1 = iVar3 + iVar2;
        if (1000 < iVar1) break;
        if (iVar1 == param_3 && iVar2 != iVar3) {
          iVar5 = (int)lVar6 - iVar10;
          break;
        }
        lVar6 = lVar6 + 1;
      } while (uVar8 != (uint)lVar6);
    }
    iVar10 = iVar10 + -0x11;
    uVar9 = uVar9 + 1;
    if (-1 < iVar5) {
      return;
    }
  } while( true );
}

