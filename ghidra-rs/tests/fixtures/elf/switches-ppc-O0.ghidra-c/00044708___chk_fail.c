
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void __chk_fail(void)

{
  undefined1 uVar1;
  undefined1 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  int iVar6;
  uint uVar7;
  undefined8 in_r0;
  undefined4 *in__r3;
  ulonglong in_r4;
  undefined4 *puVar9;
  longlong lVar8;
  ulonglong in_r5;
  int iVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  
  trapWord(0x1f,in_r0,in_r0);
  puVar9 = (undefined4 *)in_r4;
  iVar10 = (int)in_r5;
  if (0xf < (in_r5 & 0xffffffff)) {
    if (ZEXT48(in__r3) <= (in_r4 & 0xffffffff)) {
      uVar3 = *puVar9;
      uVar12 = in_r4 & 0xfffffffc;
      uVar4 = *(undefined4 *)((int)puVar9 + iVar10 + -4);
      uVar13 = (((in_r4 & 3) + in_r5) - 4 & 0xffffffff) >> 2;
      lVar8 = ZEXT48(in__r3) - (in_r4 & 3);
      do {
        uVar12 = uVar12 + 4;
        lVar8 = lVar8 + 4;
        *(undefined4 *)lVar8 = *(undefined4 *)uVar12;
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
      *(undefined4 *)((int)in__r3 + iVar10 + -4) = uVar4;
      *in__r3 = uVar3;
      return;
    }
    uVar3 = *(undefined4 *)((int)puVar9 + iVar10 + -4);
    uVar13 = in_r5 + ZEXT48(in__r3) & 0xfffffffc;
    uVar4 = *puVar9;
    uVar11 = uVar13 - ZEXT48(in__r3);
    uVar12 = (uVar11 & 0xffffffff) >> 2;
    if (uVar12 != 0) {
      lVar8 = in_r4 + uVar11;
      iVar10 = -4;
      do {
        lVar8 = lVar8 + -4;
        *(undefined4 *)((int)uVar13 + iVar10) = *(undefined4 *)lVar8;
        iVar10 = iVar10 + -4;
        uVar12 = uVar12 - 1;
      } while (uVar12 != 0);
    }
    *in__r3 = uVar4;
    *(undefined4 *)((int)(in_r5 + ZEXT48(in__r3)) + -4) = uVar3;
    return;
  }
  if (3 < (in_r5 & 0xffffffff)) {
    uVar7 = (uint)((in_r5 & 0xffffffff) >> 1) & 4;
    uVar5 = *(undefined4 *)((int)puVar9 + uVar7);
    uVar3 = *(undefined4 *)((int)puVar9 + (iVar10 - uVar7) + -4);
    uVar4 = *(undefined4 *)((int)puVar9 + iVar10 + -4);
    *in__r3 = *puVar9;
    *(undefined4 *)((int)in__r3 + uVar7) = uVar5;
    *(undefined4 *)((int)in__r3 + (iVar10 - uVar7) + -4) = uVar3;
    *(undefined4 *)((int)in__r3 + iVar10 + -4) = uVar4;
    return;
  }
  if ((in_r5 & 0xffffffff) != 0) {
    iVar6 = (int)((in_r5 & 0xffffffff) >> 1);
    uVar2 = *(undefined1 *)((int)puVar9 + iVar6);
    uVar1 = *(undefined1 *)((int)puVar9 + iVar10 + -1);
    *(undefined1 *)in__r3 = *(undefined1 *)puVar9;
    *(undefined1 *)((int)in__r3 + iVar6) = uVar2;
    *(undefined1 *)((int)in__r3 + iVar10 + -1) = uVar1;
  }
  return;
}

