
int sum_all(uint param_1,int param_2)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int *piVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int local_14;
  
  piVar3 = &param_2;
  if ((int)param_1 < 1) {
    iVar1 = 0;
  }
  else {
    uVar5 = 0;
    piVar7 = piVar3;
    if (param_1 < 8) {
      iVar1 = 0;
    }
    else if (&local_14 < piVar3 + param_1 && piVar3 < (int *)((int)register0x00000010 - 0x10U)) {
      iVar1 = 0;
      uVar5 = 0;
    }
    else {
      uVar5 = param_1 & 0x7ffffff8;
      piVar7 = piVar3 + uVar5;
      iVar1 = 0;
      iVar2 = 0;
      iVar8 = 0;
      iVar9 = 0;
      iVar10 = 0;
      iVar11 = 0;
      iVar12 = 0;
      iVar13 = 0;
      uVar6 = uVar5;
      do {
        iVar1 = iVar1 + *piVar3;
        iVar2 = iVar2 + piVar3[1];
        iVar8 = iVar8 + piVar3[2];
        iVar9 = iVar9 + piVar3[3];
        iVar10 = iVar10 + piVar3[4];
        iVar11 = iVar11 + piVar3[5];
        iVar12 = iVar12 + piVar3[6];
        iVar13 = iVar13 + piVar3[7];
        piVar3 = piVar3 + 8;
        uVar6 = uVar6 - 8;
      } while (uVar6 != 0);
      iVar1 = iVar13 + iVar9 + iVar11 + iVar2 + iVar12 + iVar8 + iVar10 + iVar1;
      if (param_1 == uVar5) {
        return iVar1;
      }
    }
    uVar4 = param_1 & 3;
    uVar6 = uVar5;
    if (uVar4 != 0) {
      piVar3 = piVar7;
      do {
        piVar7 = piVar3 + 1;
        iVar1 = iVar1 + *piVar3;
        uVar6 = uVar6 + 1;
        uVar4 = uVar4 - 1;
        piVar3 = piVar7;
      } while (uVar4 != 0);
    }
    if (uVar5 - param_1 < 0xfffffffd) {
      iVar2 = param_1 - uVar6;
      piVar7 = piVar7 + 2;
      do {
        iVar1 = iVar1 + piVar7[-2] + piVar7[-1] + *piVar7 + piVar7[1];
        piVar7 = piVar7 + 4;
        iVar2 = iVar2 + -4;
      } while (iVar2 != 0);
    }
  }
  return iVar1;
}

