
void FUN_140053e40(longlong param_1,uint param_2)

{
  uint *puVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  int iVar7;
  ulonglong uVar8;
  uint *puVar9;
  sbyte sVar10;
  ulonglong uVar11;
  longlong lVar12;
  uint uVar13;
  longlong lVar14;
  longlong lVar15;
  int iVar16;
  uint *puVar17;
  ulonglong uVar18;
  
  puVar1 = (uint *)(param_1 + 0x18);
  iVar16 = (int)param_2 >> 5;
  iVar7 = *(int *)(param_1 + 0x14);
  puVar9 = puVar1;
  if (iVar16 < iVar7) {
    lVar12 = (longlong)iVar7 * 4;
    lVar14 = (longlong)iVar16;
    puVar17 = puVar1 + lVar14;
    lVar15 = lVar14 * 4;
    if ((param_2 & 0x1f) == 0) {
      if (lVar15 < lVar12) {
        uVar8 = lVar15 + param_1 + 0x1c;
        uVar11 = lVar12 + param_1 + 0x18;
        if (uVar11 < uVar8) {
          uVar11 = uVar8;
        }
        uVar11 = ((uVar11 + lVar14 * -4) - param_1) - 0x19;
        if ((0x2b < uVar11) && (0x1f < (uint)(iVar16 * -4))) {
          uVar11 = (uVar11 >> 2) + 1;
          uVar18 = uVar11 & 0xfffffffffffffff8;
          puVar9 = puVar1 + uVar18;
          puVar17 = puVar17 + uVar18;
          uVar8 = 0;
          do {
            puVar3 = (undefined8 *)(lVar15 + param_1 + 0x18 + uVar8 * 4);
            uVar4 = puVar3[1];
            puVar2 = (undefined8 *)(lVar15 + param_1 + 0x28 + uVar8 * 4);
            uVar5 = *puVar2;
            uVar6 = puVar2[1];
            puVar2 = (undefined8 *)(param_1 + 0x18 + uVar8 * 4);
            *puVar2 = *puVar3;
            puVar2[1] = uVar4;
            puVar2 = (undefined8 *)(param_1 + 0x28 + uVar8 * 4);
            *puVar2 = uVar5;
            puVar2[1] = uVar6;
            uVar8 = uVar8 + 8;
          } while (uVar18 != uVar8);
          if (uVar11 == uVar18) goto LAB_140053f66;
        }
        do {
          uVar13 = *puVar17;
          puVar17 = puVar17 + 1;
          *puVar9 = uVar13;
          puVar9 = puVar9 + 1;
        } while (puVar17 < puVar1 + iVar7);
      }
    }
    else {
      sVar10 = (sbyte)(param_2 & 0x1f);
      uVar13 = *puVar17 >> sVar10;
      if (lVar15 + 4 < lVar12) {
        puVar17 = puVar17 + 1;
        do {
          *puVar9 = (*puVar17 << (0x20U - sVar10 & 0x1f)) + uVar13;
          puVar9 = puVar9 + 1;
          uVar13 = *puVar17;
          puVar17 = puVar17 + 1;
          uVar13 = uVar13 >> sVar10;
        } while (puVar17 < puVar1 + iVar7);
      }
      *puVar9 = uVar13;
      puVar9 = puVar9 + (uVar13 != 0);
    }
  }
LAB_140053f66:
  iVar7 = (int)((ulonglong)((longlong)puVar9 - (longlong)puVar1) >> 2);
  *(int *)(param_1 + 0x14) = iVar7;
  if (iVar7 == 0) {
    *puVar1 = 0;
  }
  return;
}

