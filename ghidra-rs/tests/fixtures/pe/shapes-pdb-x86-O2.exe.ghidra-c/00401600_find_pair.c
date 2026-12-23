
int __cdecl find_pair(int *param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  int iVar6;
  int iVar7;
  int local_20;
  
  iVar4 = 0;
  if (0 < param_2) {
    iVar4 = param_2;
  }
  iVar2 = -1;
  local_20 = param_2;
  iVar7 = 0;
  piVar5 = param_1;
  iVar6 = 0;
  do {
    if (iVar6 == iVar4) {
      return iVar2;
    }
    if (iVar6 + 1 < param_2) {
      iVar3 = 1;
      do {
        iVar1 = piVar5[iVar3] + param_1[iVar6];
        if (1000 < iVar1) break;
        if (iVar1 == param_3 && param_1[iVar6] != piVar5[iVar3]) {
          iVar2 = iVar3 - iVar7;
          break;
        }
        iVar3 = iVar3 + 1;
      } while (local_20 != iVar3);
    }
    iVar7 = iVar7 + -0x11;
    local_20 = local_20 + -1;
    piVar5 = piVar5 + 1;
    iVar6 = iVar6 + 1;
    if (-1 < iVar2) {
      return iVar2;
    }
  } while( true );
}

