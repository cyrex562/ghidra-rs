
int FUN_004013ba(int *param_1,uint param_2,int param_3)

{
  uint uVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  int *piVar9;
  
  iVar5 = 1;
  iVar3 = -1;
  uVar7 = 0;
  uVar8 = param_2;
  piVar9 = param_1;
  do {
    piVar9 = piVar9 + 1;
    uVar8 = uVar8 - 1;
    if (uVar7 == (param_2 & ~((int)param_2 >> 0x1f))) {
      return iVar3;
    }
    iVar4 = iVar3;
    if ((int)(uVar7 + 1) < (int)param_2) {
      uVar1 = uVar8;
      piVar2 = piVar9;
      iVar4 = iVar5;
      do {
        iVar6 = *piVar2 + param_1[uVar7];
        if (1000 < iVar6) break;
        if ((param_1[uVar7] != *piVar2) && (iVar6 == param_3)) goto LAB_004013e0;
        iVar4 = iVar4 + 1;
        uVar1 = uVar1 - 1;
        piVar2 = piVar2 + 1;
      } while (uVar1 != 0);
      iVar4 = iVar3;
    }
LAB_004013e0:
    iVar5 = iVar5 + 0x11;
    iVar3 = iVar4;
    uVar7 = uVar7 + 1;
    if (-1 < iVar4) {
      return iVar4;
    }
  } while( true );
}

