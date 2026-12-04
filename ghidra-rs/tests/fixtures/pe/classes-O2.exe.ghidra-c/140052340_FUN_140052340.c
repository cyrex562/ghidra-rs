
void FUN_140052340(longlong param_1,longlong param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  int *piVar8;
  ulonglong uVar9;
  longlong lVar10;
  undefined1 (*pauVar11) [16];
  longlong lVar12;
  ulonglong uVar13;
  int iVar14;
  uint *puVar15;
  
  lVar10 = param_1;
  if (*(int *)(param_1 + 0x14) < *(int *)(param_2 + 0x14)) {
    lVar10 = param_2;
    param_2 = param_1;
  }
  iVar3 = *(int *)(lVar10 + 0x14);
  iVar4 = *(int *)(param_2 + 0x14);
  uVar1 = (longlong)iVar4 + (longlong)iVar3;
  iVar14 = (int)uVar1;
  uVar9 = uVar1 & 0xffffffff;
  puVar6 = FUN_140051ef0((uint)(*(int *)(lVar10 + 0xc) < iVar14) + *(int *)(lVar10 + 8));
  if (puVar6 != (undefined8 *)0x0) {
    pauVar11 = (undefined1 (*) [16])(puVar6 + 3);
    if (0 < iVar14) {
      uVar7 = (longlong)puVar6 + uVar1 * 4 + 0x18;
      uVar13 = (longlong)puVar6 + 0x1cU;
      if ((longlong)puVar6 + 0x1cU < uVar7) {
        uVar13 = uVar7;
      }
      FUN_14000f280(pauVar11,0,((uVar13 - (longlong)puVar6) - 0x19 & 0xfffffffffffffffc) + 4);
    }
    if (0 < iVar4) {
      puVar15 = (uint *)(param_2 + 0x18);
      do {
        uVar5 = *puVar15;
        if ((ulonglong)uVar5 != 0) {
          lVar12 = 0;
          uVar13 = 0;
          do {
            uVar7 = *(uint *)(*pauVar11 + lVar12) + uVar13 +
                    (ulonglong)*(uint *)(lVar10 + 0x18 + lVar12) * (ulonglong)uVar5;
            uVar13 = uVar7 >> 0x20;
            *(int *)(*pauVar11 + lVar12) = (int)uVar7;
            lVar2 = lVar10 + 0x18 + lVar12;
            lVar12 = lVar12 + 4;
          } while (lVar2 + 4U < lVar10 + (longlong)iVar3 * 4 + 0x18U);
          *(int *)(*pauVar11 + lVar12) = (int)(uVar7 >> 0x20);
        }
        puVar15 = puVar15 + 1;
        pauVar11 = (undefined1 (*) [16])(*pauVar11 + 4);
      } while (puVar15 < (uint *)(param_2 + (longlong)iVar4 * 4 + 0x18));
    }
    if (0 < iVar14) {
      piVar8 = (int *)((longlong)puVar6 + uVar1 * 4 + 0x14);
      do {
        iVar14 = (int)uVar9;
        if (*piVar8 != 0) goto LAB_14005247f;
        piVar8 = piVar8 + -1;
        uVar9 = (ulonglong)(iVar14 - 1U);
      } while (iVar14 - 1U != 0 && 0 < iVar14);
      iVar14 = 0;
    }
LAB_14005247f:
    *(int *)((longlong)puVar6 + 0x14) = iVar14;
  }
  return;
}

