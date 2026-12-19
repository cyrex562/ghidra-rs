
void find_pair(int param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int local_20;
  
  iVar6 = 0;
  iVar9 = 0;
  if (0 < param_2) {
    iVar9 = param_2;
  }
  iVar4 = -1;
  local_20 = param_2;
  iVar7 = 0;
  iVar8 = param_1;
  do {
    if (iVar7 == iVar9) {
      return;
    }
    if (iVar7 + 1 < param_2) {
      iVar2 = *(int *)(param_1 + iVar7 * 4);
      iVar5 = 1;
      do {
        iVar3 = *(int *)(iVar8 + iVar5 * 4);
        iVar1 = iVar3 + iVar2;
        if (1000 < iVar1) break;
        if (iVar1 == param_3 && iVar2 != iVar3) {
          iVar4 = iVar5 - iVar6;
          break;
        }
        iVar5 = iVar5 + 1;
      } while (local_20 != iVar5);
    }
    iVar6 = iVar6 + -0x11;
    local_20 = local_20 + -1;
    iVar8 = iVar8 + 4;
    iVar7 = iVar7 + 1;
    if (-1 < iVar4) {
      return;
    }
  } while( true );
}

