
undefined8 * FUN_140055140(undefined8 *param_1,uint param_2)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  int iVar3;
  sbyte sVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  undefined1 (*pauVar9) [16];
  int iVar10;
  undefined1 (*pauVar11) [16];
  uint *puVar12;
  ulonglong uVar13;
  uint *puVar14;
  uint *puVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  int iVar18;
  uint uVar19;
  
  uVar19 = (int)param_2 >> 5;
  iVar10 = *(int *)(param_1 + 1);
  iVar18 = *(int *)((longlong)param_1 + 0x14) + uVar19;
  for (iVar3 = *(int *)((longlong)param_1 + 0xc); iVar3 <= iVar18; iVar3 = iVar3 * 2) {
    iVar10 = iVar10 + 1;
  }
  puVar8 = FUN_140054940(iVar10);
  if (puVar8 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  pauVar9 = (undefined1 (*) [16])(puVar8 + 3);
  if (0 < (int)uVar19) {
    FUN_140011c90(pauVar9,0,(ulonglong)uVar19 << 2);
    pauVar9 = (undefined1 (*) [16])((longlong)puVar8 + (ulonglong)(uVar19 - 1) * 4 + 0x1c);
  }
  puVar14 = (uint *)(param_1 + 3);
  puVar15 = (uint *)((longlong)param_1 + (longlong)*(int *)((longlong)param_1 + 0x14) * 4 + 0x18);
  if ((param_2 & 0x1f) == 0) {
    puVar12 = (uint *)((longlong)param_1 + 0x1cU);
    if ((uint *)((longlong)param_1 + 0x1cU) < puVar15) {
      puVar12 = puVar15;
    }
    uVar13 = (longlong)puVar12 + (-0x19 - (longlong)param_1);
    pauVar11 = pauVar9;
    if ((0x2b < uVar13) && (0x1f < (ulonglong)((longlong)pauVar9 + (-0x18 - (longlong)param_1)))) {
      uVar13 = (uVar13 >> 2) + 1;
      uVar16 = uVar13 & 0xfffffffffffffff8;
      puVar14 = puVar14 + uVar16;
      pauVar11 = (undefined1 (*) [16])(*pauVar9 + uVar16 * 4);
      uVar17 = 0;
      do {
        puVar1 = (undefined8 *)((longlong)param_1 + uVar17 * 4 + 0x18);
        uVar5 = puVar1[1];
        puVar2 = (undefined8 *)((longlong)param_1 + uVar17 * 4 + 0x28);
        uVar6 = *puVar2;
        uVar7 = puVar2[1];
        *(undefined8 *)(*pauVar9 + uVar17 * 4) = *puVar1;
        *(undefined8 *)((longlong)(*pauVar9 + uVar17 * 4) + 8) = uVar5;
        *(undefined8 *)(pauVar9[1] + uVar17 * 4) = uVar6;
        *(undefined8 *)((longlong)(pauVar9[1] + uVar17 * 4) + 8) = uVar7;
        uVar17 = uVar17 + 8;
      } while (uVar16 != uVar17);
      if (uVar13 == uVar16) goto LAB_140055292;
    }
    do {
      uVar19 = *puVar14;
      puVar14 = puVar14 + 1;
      *(uint *)*pauVar11 = uVar19;
      pauVar11 = (undefined1 (*) [16])(*pauVar11 + 4);
    } while (puVar14 < puVar15);
  }
  else {
    sVar4 = (sbyte)(param_2 & 0x1f);
    uVar19 = 0;
    do {
      *(uint *)*pauVar9 = *puVar14 << sVar4 | uVar19;
      pauVar9 = (undefined1 (*) [16])(*pauVar9 + 4);
      uVar19 = *puVar14;
      puVar14 = puVar14 + 1;
      uVar19 = uVar19 >> (0x20U - sVar4 & 0x1f);
    } while (puVar14 < puVar15);
    *(uint *)*pauVar9 = uVar19;
    iVar18 = (iVar18 + 1) - (uint)(uVar19 == 0);
  }
LAB_140055292:
  *(int *)((longlong)puVar8 + 0x14) = iVar18;
  if (*(int *)(param_1 + 1) < 10) {
    FUN_140054a30(0);
    *param_1 = (&DAT_140073570)[*(int *)(param_1 + 1)];
    (&DAT_140073570)[*(int *)(param_1 + 1)] = param_1;
    if (DAT_140073500 == 2) {
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140073510);
    }
  }
  else {
    free(param_1);
  }
  return puVar8;
}

