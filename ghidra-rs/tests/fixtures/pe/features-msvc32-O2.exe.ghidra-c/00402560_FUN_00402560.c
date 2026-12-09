
float10 __cdecl FUN_00402560(int param_1,int param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  double dVar10;
  double local_10;
  
  dVar10 = 0.0;
  uVar9 = 0;
  local_10 = 0.0;
  if (3 < param_2) {
    do {
      iVar5 = uVar9 + ((uVar9 + 3) / 5) * -5;
      iVar2 = uVar9 * 8;
      iVar6 = uVar9 + ((uVar9 + 2) / 5) * -5;
      iVar3 = uVar9 * 8;
      iVar7 = uVar9 + ((uVar9 + 1) / 5) * -5;
      iVar4 = uVar9 * 8;
      uVar8 = uVar9 % 5;
      iVar1 = uVar9 * 8;
      uVar9 = uVar9 + 4;
      dVar10 = dVar10 + (double)(&DAT_00404150)[uVar8] * *(double *)(param_1 + iVar1) +
               (double)(&DAT_00404158)[iVar7] * *(double *)(param_1 + 8 + iVar4) +
               (double)(&DAT_00404160)[iVar6] * *(double *)(param_1 + 0x10 + iVar3) +
               (double)(&DAT_00404168)[iVar5] * *(double *)(param_1 + 0x18 + iVar2);
    } while ((int)uVar9 < param_2 + -3);
    local_10 = dVar10;
  }
  if ((int)uVar9 < param_2) {
    do {
      uVar8 = uVar9 % 5;
      iVar1 = uVar9 * 8;
      uVar9 = uVar9 + 1;
      local_10 = local_10 + (double)(&DAT_00404150)[uVar8] * *(double *)(param_1 + iVar1);
    } while ((int)uVar9 < param_2);
  }
  return (float10)local_10;
}

