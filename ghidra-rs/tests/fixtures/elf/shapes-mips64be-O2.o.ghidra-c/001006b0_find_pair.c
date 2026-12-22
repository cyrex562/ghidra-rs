
int find_pair(int *param_1,int param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  int iVar8;
  int iVar9;
  int *piVar10;
  int iVar11;
  
  iVar5 = param_2;
  if (param_2 < 1) {
    iVar5 = 0;
  }
  iVar6 = 1;
  lVar7 = 0;
  iVar2 = -1;
  piVar3 = param_1;
  iVar4 = param_2;
  do {
    iVar4 = iVar4 + -1;
    piVar3 = piVar3 + 1;
    if (lVar7 == iVar5) {
      return iVar2;
    }
    iVar1 = iVar2;
    if ((int)(lVar7 + 1) < param_2) {
      piVar10 = piVar3;
      iVar8 = iVar4;
      iVar9 = iVar6;
      do {
        iVar11 = *piVar10 + param_1[lVar7];
        iVar1 = iVar2;
        if ((1000 < iVar11) || ((param_1[lVar7] != *piVar10 && (iVar1 = iVar9, iVar11 == param_3))))
        break;
        iVar8 = iVar8 + -1;
        piVar10 = piVar10 + 1;
        iVar9 = iVar9 + 1;
        iVar1 = iVar2;
      } while (iVar8 != 0);
    }
    iVar6 = iVar6 + 0x11;
    lVar7 = lVar7 + 1;
    iVar2 = iVar1;
    if (-1 < iVar1) {
      return iVar1;
    }
  } while( true );
}

