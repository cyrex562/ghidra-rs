
void FUN_1400d04d0(longlong param_1)

{
  uint uVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  int iVar6;
  undefined1 (*pauVar7) [16];
  ulonglong uVar8;
  uint uVar9;
  
  uVar1 = *(int *)(param_1 + 0x3c) * 2;
  uVar9 = 0x100;
  if (0x100 < uVar1) {
    uVar9 = uVar1;
  }
  if ((*(int *)(param_1 + 0x3c) != 0) && (DAT_14011ea70 != (code *)0x0)) {
    (*DAT_14011ea70)();
  }
  pauVar7 = (undefined1 (*) [16])FUN_140002c10((ulonglong)uVar9 << 3);
  if (pauVar7 != (undefined1 (*) [16])0x0) {
    FUN_1400d1de0(pauVar7,0,(ulonglong)uVar9 << 3);
  }
  if ((*(int *)(param_1 + 0x3c) != 0) && (DAT_14011ea78 != (code *)0x0)) {
    (*DAT_14011ea78)();
  }
  if (pauVar7 == (undefined1 (*) [16])0x0) {
    return;
  }
  uVar1 = *(uint *)(param_1 + 0x3c);
  lVar2 = *(longlong *)(param_1 + 0x40);
  if ((ulonglong)uVar1 == 0) {
    if (lVar2 == 0) goto LAB_1400d05d4;
  }
  else {
    uVar8 = 0;
    do {
      lVar5 = *(longlong *)(lVar2 + uVar8 * 8);
      while (lVar5 != 0) {
        uVar4 = (ulonglong)*(uint *)(lVar5 + 0x10) % (ulonglong)uVar9;
        lVar3 = *(longlong *)(lVar5 + 0x18);
        *(undefined8 *)(lVar5 + 0x18) = *(undefined8 *)(*pauVar7 + uVar4 * 8);
        *(longlong *)(*pauVar7 + uVar4 * 8) = lVar5;
        lVar5 = lVar3;
      }
      uVar8 = uVar8 + 1;
    } while (uVar8 != uVar1);
  }
  if (DAT_14011ca28 != 0) {
    iVar6 = (*DAT_14011ca60)(lVar2);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar6;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(lVar2);
LAB_1400d05d4:
  *(undefined1 (**) [16])(param_1 + 0x40) = pauVar7;
  *(uint *)(param_1 + 0x3c) = uVar9;
  return;
}

