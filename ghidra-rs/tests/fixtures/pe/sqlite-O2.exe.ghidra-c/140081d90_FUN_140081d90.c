
void FUN_140081d90(longlong param_1)

{
  ushort uVar1;
  longlong lVar2;
  bool bVar3;
  uint uVar4;
  short sVar5;
  int iVar6;
  longlong lVar7;
  uint uVar8;
  longlong lVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  uVar1 = *(ushort *)(param_1 + 0x60);
  iVar6 = 0;
  if (uVar1 == 0) {
LAB_140081e4b:
    sVar5 = 0;
  }
  else {
    lVar2 = *(longlong *)(*(longlong *)(param_1 + 0x18) + 8);
    lVar9 = *(longlong *)(param_1 + 8);
    if (uVar1 == 1) {
      uVar10 = 0;
LAB_140081e16:
      lVar9 = (longlong)*(short *)(lVar9 + uVar10 * 2);
      if (lVar9 < 0) {
        uVar4 = 1;
      }
      else {
        uVar4 = (uint)*(byte *)(lVar2 + 0xd + lVar9 * 0x18);
      }
      iVar6 = uVar4 + iVar6;
    }
    else {
      uVar10 = 0;
      iVar6 = 0;
      do {
        lVar7 = (longlong)*(short *)(lVar9 + uVar10 * 2);
        uVar4 = 1;
        uVar8 = 1;
        if (-1 < lVar7) {
          uVar8 = (uint)*(byte *)(lVar2 + 0xd + lVar7 * 0x18);
        }
        lVar7 = (longlong)*(short *)(lVar9 + 2 + uVar10 * 2);
        if (-1 < lVar7) {
          uVar4 = (uint)*(byte *)(lVar2 + 0xd + lVar7 * 0x18);
        }
        iVar6 = iVar6 + uVar8 + uVar4;
        uVar10 = uVar10 + 2;
      } while ((uVar1 & 0xfffffffe) != uVar10);
      if ((uVar1 & 1) != 0) goto LAB_140081e16;
    }
    uVar4 = iVar6 << 2;
    uVar10 = (ulonglong)uVar4;
    if (uVar4 < 8) {
      if (uVar10 == 0) goto LAB_140081e4b;
      uVar10 = 0;
      sVar5 = 0x1e;
    }
    else {
      sVar5 = 0x28;
      if (0xff < uVar4) {
        sVar5 = 0x28;
        uVar11 = uVar10;
        do {
          sVar5 = sVar5 + 0x28;
          uVar10 = uVar11 >> 4;
          bVar3 = 0xfff < uVar11;
          uVar11 = uVar10;
        } while (bVar3);
      }
      if (0xf < uVar10) {
        uVar11 = uVar10;
        do {
          sVar5 = sVar5 + 10;
          uVar10 = uVar11 >> 1;
          bVar3 = 0x1f < uVar11;
          uVar11 = uVar10;
        } while (bVar3);
      }
    }
    sVar5 = sVar5 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar10 & 7) * 2) + -10;
  }
  *(short *)(param_1 + 0x5c) = sVar5;
  return;
}

