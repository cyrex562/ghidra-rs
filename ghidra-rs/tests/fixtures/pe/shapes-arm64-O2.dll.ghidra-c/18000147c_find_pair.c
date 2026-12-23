
int find_pair(int *param_1,uint param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  uint uVar5;
  int iVar6;
  ulonglong uVar7;
  uint uVar8;
  int iVar9;
  int *piVar10;
  
                    /* 0x147c  11  find_pair */
  iVar6 = 1;
  uVar7 = 0;
  iVar3 = -1;
  piVar4 = param_1;
  uVar5 = param_2;
  do {
    uVar5 = uVar5 - 1;
    piVar4 = piVar4 + 1;
    if (uVar7 == (param_2 & ((int)param_2 >> 0x1f ^ 0xffffffffU))) {
      return iVar3;
    }
    iVar2 = iVar3;
    if ((int)(uVar7 + 1) < (int)param_2) {
      piVar10 = piVar4;
      iVar9 = iVar6;
      uVar8 = uVar5;
      do {
        iVar1 = *piVar10 + param_1[uVar7];
        iVar2 = iVar3;
        if ((1000 < iVar1) || ((param_1[uVar7] != *piVar10 && (iVar2 = iVar9, iVar1 == param_3))))
        break;
        uVar8 = uVar8 - 1;
        iVar9 = iVar9 + 1;
        piVar10 = piVar10 + 1;
        iVar2 = iVar3;
      } while (uVar8 != 0);
    }
    iVar6 = iVar6 + 0x11;
    uVar7 = uVar7 + 1;
    iVar3 = iVar2;
    if (-1 < iVar2) {
      return iVar2;
    }
  } while( true );
}

