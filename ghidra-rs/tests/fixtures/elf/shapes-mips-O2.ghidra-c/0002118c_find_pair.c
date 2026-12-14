
void find_pair(int *param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int *piVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  
  iVar2 = param_2;
  if (param_2 < 1) {
    iVar2 = 0;
  }
  iVar1 = -1;
  iVar5 = 1;
  iVar6 = 0;
  piVar3 = param_1;
  iVar4 = param_2;
  do {
    iVar4 = iVar4 + -1;
    piVar3 = piVar3 + 1;
    if (iVar6 == iVar2) {
      return;
    }
    if (iVar6 + 1 < param_2) {
      piVar7 = piVar3;
      iVar8 = iVar5;
      iVar9 = iVar4;
      do {
        iVar10 = *piVar7 + param_1[iVar6];
        if (1000 < iVar10) break;
        if ((param_1[iVar6] != *piVar7) && (iVar10 == param_3)) {
          iVar1 = iVar8;
          break;
        }
        piVar7 = piVar7 + 1;
        iVar9 = iVar9 + -1;
        iVar8 = iVar8 + 1;
      } while (iVar9 != 0);
    }
    iVar5 = iVar5 + 0x11;
    iVar6 = iVar6 + 1;
    if (-1 < iVar1) {
      return;
    }
  } while( true );
}

