
ulonglong FUN_140054290(longlong param_1,longlong param_2)

{
  int iVar1;
  ulonglong uVar2;
  uint *puVar3;
  uint uVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar8;
  uint *puVar9;
  uint *puVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  longlong lVar13;
  uint *puVar14;
  uint *puVar15;
  
  iVar1 = *(int *)(param_2 + 0x14);
  lVar6 = (longlong)iVar1;
  uVar2 = 0;
  if (iVar1 <= *(int *)(param_1 + 0x14)) {
    puVar3 = (uint *)(param_2 + 0x18);
    uVar5 = lVar6 - 1;
    puVar14 = (uint *)(param_2 + lVar6 * 4 + 0x14);
    puVar15 = (uint *)(param_1 + 0x18);
    uVar4 = *(uint *)(param_1 + 0x14 + lVar6 * 4);
    uVar8 = *(int *)(param_2 + 0x14 + lVar6 * 4) + 1;
    uVar2 = (ulonglong)uVar4 / (ulonglong)uVar8;
    if (uVar8 <= uVar4) {
      uVar12 = 0;
      uVar7 = 0;
      puVar9 = puVar15;
      puVar10 = puVar3;
      do {
        uVar4 = *puVar10;
        puVar10 = puVar10 + 1;
        uVar11 = uVar4 * uVar2 + uVar7;
        uVar7 = uVar11 >> 0x20;
        lVar13 = (ulonglong)*puVar9 - ((uVar11 & 0xffffffff) + uVar12);
        *puVar9 = (uint)lVar13;
        uVar12 = (ulonglong)((uint)((ulonglong)lVar13 >> 0x20) & 1);
        puVar9 = puVar9 + 1;
      } while (puVar10 <= puVar14);
      if (*(int *)(param_1 + lVar6 * 4 + 0x14) == 0) {
        if (2 < iVar1) {
          lVar6 = lVar6 * 4 + 0x14;
          do {
            if (*(int *)(param_1 + -4 + lVar6) != 0) break;
            uVar5 = (ulonglong)((int)uVar5 - 1);
            lVar6 = lVar6 + -4;
          } while (0x1c < lVar6);
        }
        *(int *)(param_1 + 0x14) = (int)uVar5;
      }
    }
    uVar4 = (uint)uVar5;
    iVar1 = FUN_1400528a0(param_1,param_2);
    if (-1 < iVar1) {
      uVar7 = 0;
      do {
        uVar8 = *puVar3;
        puVar3 = puVar3 + 1;
        lVar6 = (ulonglong)*puVar15 - (uVar8 + uVar7);
        *puVar15 = (uint)lVar6;
        uVar7 = (ulonglong)((uint)((ulonglong)lVar6 >> 0x20) & 1);
        puVar15 = puVar15 + 1;
      } while (puVar3 <= puVar14);
      uVar2 = (ulonglong)((int)uVar2 + 1);
      if (*(int *)(param_1 + 0x18 + (longlong)(int)uVar4 * 4) == 0) {
        if (1 < (int)uVar4) {
          lVar6 = (longlong)(int)uVar4 * 4 + 0x18;
          do {
            uVar4 = (uint)uVar5;
            if (*(int *)(param_1 + -4 + lVar6) != 0) break;
            uVar4 = uVar4 - 1;
            uVar5 = (ulonglong)uVar4;
            lVar6 = lVar6 + -4;
          } while (0x1c < lVar6);
        }
        *(uint *)(param_1 + 0x14) = uVar4;
      }
    }
  }
  return uVar2;
}

