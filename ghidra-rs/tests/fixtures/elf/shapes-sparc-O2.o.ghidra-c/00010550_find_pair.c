
/* WARNING: Removing unreachable block (ram,0x00010550) */
/* WARNING: Removing unreachable block (ram,0x0001060c) */

undefined8 find_pair(int *param_1,int param_2,int param_3)

{
  int *piVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  
  iVar9 = 0;
  if (0 < param_2) {
    iVar9 = param_2;
  }
  iVar8 = -1;
  iVar2 = 1;
  iVar3 = 0;
  piVar1 = param_1;
  iVar10 = param_2;
  do {
    iVar10 = iVar10 + -1;
    piVar1 = piVar1 + 1;
    if (iVar3 == iVar9) break;
    if (iVar3 + 1 < param_2) {
      piVar4 = piVar1;
      iVar5 = iVar2;
      iVar6 = iVar10;
      do {
        iVar7 = *piVar4 + param_1[iVar3];
        if (1000 < iVar7) break;
        if ((param_1[iVar3] != *piVar4) && (iVar7 == param_3)) {
          iVar8 = iVar5;
          break;
        }
        iVar5 = iVar5 + 1;
        iVar6 = iVar6 + -1;
        piVar4 = piVar4 + 1;
      } while (iVar6 != 0);
    }
    iVar2 = iVar2 + 0x11;
    iVar3 = iVar3 + 1;
  } while (iVar8 < 0);
  return CONCAT44(param_2,iVar8);
}

