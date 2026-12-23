
int find_pair(int *param_1,uint param_2,int param_3)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  int *piVar9;
  
  iVar8 = 1;
  iVar2 = -1;
  uVar6 = 0;
  uVar7 = param_2;
  piVar9 = param_1;
  do {
    piVar9 = piVar9 + 1;
    uVar7 = uVar7 - 1;
    if (uVar6 == (param_2 & ~((int)param_2 >> 0x1f))) {
      return iVar2;
    }
    iVar3 = iVar2;
    if ((int)(uVar6 + 1) < (int)param_2) {
      uVar1 = uVar7;
      iVar3 = iVar8;
      piVar4 = piVar9;
      do {
        iVar5 = *piVar4 + param_1[uVar6];
        if (1000 < iVar5) break;
        if ((param_1[uVar6] != *piVar4) && (iVar5 == param_3)) goto LAB_000209d0;
        iVar3 = iVar3 + 1;
        uVar1 = uVar1 - 1;
        piVar4 = piVar4 + 1;
      } while (uVar1 != 0);
      iVar3 = iVar2;
    }
LAB_000209d0:
    iVar8 = iVar8 + 0x11;
    iVar2 = iVar3;
    uVar6 = uVar6 + 1;
    if (-1 < iVar3) {
      return iVar3;
    }
  } while( true );
}

