
void FUN_1400559e0(undefined1 (*param_1) [16],int param_2,longlong param_3)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined4 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  ulonglong uVar7;
  undefined1 (*pauVar8) [16];
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  undefined4 *puVar12;
  longlong lVar13;
  
  lVar9 = (longlong)(param_2 + -1 >> 5);
  lVar13 = (longlong)*(int *)(param_3 + 0x14);
  pauVar8 = param_1;
  if (0 < lVar13) {
    uVar7 = lVar13 * 4 + param_3 + 0x18;
    uVar10 = param_3 + 0x1cU;
    if (param_3 + 0x1cU < uVar7) {
      uVar10 = uVar7;
    }
    puVar12 = (undefined4 *)(param_3 + 0x18);
    uVar10 = (uVar10 - param_3) - 0x19;
    if ((0x2b < uVar10) && (0x1f < (ulonglong)((longlong)param_1 + (-0x18 - param_3)))) {
      uVar7 = (uVar10 >> 2) + 1;
      uVar11 = uVar7 & 0xfffffffffffffff8;
      pauVar8 = (undefined1 (*) [16])(*param_1 + uVar11 * 4);
      puVar12 = puVar12 + uVar11;
      uVar10 = 0;
      do {
        puVar1 = (undefined8 *)(param_3 + 0x18 + uVar10 * 4);
        uVar4 = puVar1[1];
        puVar2 = (undefined8 *)(param_3 + 0x28 + uVar10 * 4);
        uVar5 = *puVar2;
        uVar6 = puVar2[1];
        *(undefined8 *)(*param_1 + uVar10 * 4) = *puVar1;
        *(undefined8 *)((longlong)(*param_1 + uVar10 * 4) + 8) = uVar4;
        *(undefined8 *)(param_1[1] + uVar10 * 4) = uVar5;
        *(undefined8 *)((longlong)(param_1[1] + uVar10 * 4) + 8) = uVar6;
        uVar10 = uVar10 + 8;
      } while (uVar11 != uVar10);
      if (uVar7 == uVar11) goto LAB_140055aa3;
    }
    do {
      uVar3 = *puVar12;
      puVar12 = puVar12 + 1;
      *(undefined4 *)*pauVar8 = uVar3;
      pauVar8 = (undefined1 (*) [16])(*pauVar8 + 4);
    } while (puVar12 < (undefined4 *)(param_3 + lVar13 * 4 + 0x18));
  }
LAB_140055aa3:
  if ((undefined1 (*) [16])(*param_1 + lVar9 * 4 + 4) <= pauVar8) {
    return;
  }
  lVar13 = 0;
  if (pauVar8 <= (undefined1 (*) [16])(*param_1 + lVar9 * 4)) {
    lVar13 = (longlong)(*param_1 + lVar9 * 4) - (longlong)pauVar8;
  }
  FUN_140011c90(pauVar8,0,(lVar13 + 3U & 0xfffffffffffffffc) + 4);
  return;
}

