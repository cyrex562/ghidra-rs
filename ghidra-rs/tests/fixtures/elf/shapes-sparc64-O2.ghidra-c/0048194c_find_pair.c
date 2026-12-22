
/* WARNING: Removing unreachable block (ram,0x0048194c) */
/* WARNING: Removing unreachable block (ram,0x00481a10) */

longlong find_pair(int *param_1,uint param_2,int param_3)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  uint uVar4;
  int iVar5;
  int *piVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  int *piVar11;
  
  uVar8 = 0;
  if (0 < (int)param_2) {
    uVar8 = param_2;
  }
  iVar2 = 1;
  uVar3 = 0;
  iVar10 = -1;
  piVar11 = param_1;
  uVar1 = param_2;
  do {
    piVar11 = piVar11 + 1;
    uVar1 = uVar1 - 1;
    iVar9 = iVar10;
    if (uVar3 == uVar8) break;
    if ((int)(uVar3 + 1) < (int)param_2) {
      piVar6 = piVar11;
      iVar5 = iVar2;
      uVar4 = uVar1;
      do {
        iVar7 = *piVar6 + param_1[uVar3];
        iVar9 = iVar10;
        if ((1000 < iVar7) || ((param_1[uVar3] != *piVar6 && (iVar9 = iVar5, iVar7 == param_3))))
        break;
        iVar5 = iVar5 + 1;
        uVar4 = uVar4 - 1;
        piVar6 = piVar6 + 1;
        iVar9 = iVar10;
      } while (uVar4 != 0);
    }
    iVar2 = iVar2 + 0x11;
    uVar3 = uVar3 + 1;
    iVar10 = iVar9;
  } while (iVar9 < 0);
  return (longlong)iVar9;
}

