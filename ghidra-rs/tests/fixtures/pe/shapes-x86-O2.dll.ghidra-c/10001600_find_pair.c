
void __cdecl find_pair(int param_1,int param_2,int param_3)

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
  
                    /* 0x1600  11  find_pair */
  iVar6 = 0;
  if (0 < param_2) {
    iVar6 = param_2;
  }
  iVar4 = -1;
  local_20 = param_2;
  iVar9 = 0;
  iVar7 = param_1;
  iVar8 = 0;
  do {
    if (iVar8 == iVar6) {
      return;
    }
    if (iVar8 + 1 < param_2) {
      iVar2 = *(int *)(param_1 + iVar8 * 4);
      iVar5 = 1;
      do {
        iVar3 = *(int *)(iVar7 + iVar5 * 4);
        iVar1 = iVar3 + iVar2;
        if (1000 < iVar1) break;
        if (iVar1 == param_3 && iVar2 != iVar3) {
          iVar4 = iVar5 - iVar9;
          break;
        }
        iVar5 = iVar5 + 1;
      } while (local_20 != iVar5);
    }
    iVar9 = iVar9 + -0x11;
    local_20 = local_20 + -1;
    iVar7 = iVar7 + 4;
    iVar8 = iVar8 + 1;
    if (-1 < iVar4) {
      return;
    }
  } while( true );
}

