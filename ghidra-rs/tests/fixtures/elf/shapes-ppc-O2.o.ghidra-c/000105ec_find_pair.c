
int find_pair(int param_1,uint param_2,int param_3)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  int *piVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  
  iVar2 = -1;
  uVar3 = 0;
  do {
    if (uVar3 == (param_2 & ~((int)param_2 >> 0x1f))) {
      return iVar2;
    }
    uVar4 = uVar3 + 1;
    if ((int)uVar4 < (int)param_2) {
      piVar5 = (int *)(param_1 + uVar3 * 4);
      iVar1 = *(int *)(param_1 + uVar3 * 4);
      iVar7 = (param_2 - 1) - uVar3;
      uVar8 = uVar4;
      do {
        piVar5 = piVar5 + 1;
        iVar6 = *piVar5 + iVar1;
        if (1000 < iVar6) break;
        if ((iVar1 != *piVar5) && (iVar6 == param_3)) {
          iVar2 = uVar8 + uVar3 * 0x10;
          break;
        }
        uVar8 = uVar8 + 1;
        iVar7 = iVar7 + -1;
      } while (iVar7 != 0);
    }
    uVar3 = uVar4;
    if (-1 < iVar2) {
      return iVar2;
    }
  } while( true );
}

