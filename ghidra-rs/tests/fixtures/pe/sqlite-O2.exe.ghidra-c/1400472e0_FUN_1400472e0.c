
ulonglong FUN_1400472e0(longlong param_1)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  char cVar5;
  undefined2 uVar6;
  longlong lVar7;
  longlong *plVar8;
  ulonglong uVar9;
  longlong lVar10;
  
  while( true ) {
    lVar7 = *(longlong *)(param_1 + 0x88);
    if (*(char *)(lVar7 + 8) != '\0') {
      *(short *)(param_1 + 0x56) = (short)*(undefined4 *)(lVar7 + 0x18) + -1;
      return 0;
    }
    lVar10 = *(longlong *)(lVar7 + 0x50);
    uVar9 = (ulonglong)*(byte *)(lVar7 + 9);
    bVar1 = *(byte *)(lVar10 + 8 + uVar9);
    bVar2 = *(byte *)(lVar10 + 9 + uVar9);
    bVar3 = *(byte *)(lVar10 + 10 + uVar9);
    bVar4 = *(byte *)(lVar10 + 0xb + uVar9);
    uVar6 = *(undefined2 *)(lVar7 + 0x18);
    *(undefined2 *)(param_1 + 0x56) = uVar6;
    cVar5 = *(char *)(param_1 + 0x54);
    lVar10 = (longlong)cVar5;
    if (0x12 < lVar10) break;
    plVar8 = *(longlong **)(param_1 + 0x20);
    *(undefined2 *)(param_1 + 0x46) = 0;
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) & 0xf9;
    *(undefined2 *)(param_1 + 0x58 + lVar10 * 2) = uVar6;
    *(longlong *)(param_1 + 0x90 + lVar10 * 8) = lVar7;
    *(undefined2 *)(param_1 + 0x56) = 0;
    *(char *)(param_1 + 0x54) = cVar5 + '\x01';
    uVar9 = FUN_1400464f0(plVar8,(ulonglong)
                                 ((uint)bVar3 << 8 | (uint)bVar1 << 0x18 | (uint)bVar2 << 0x10 |
                                 (uint)bVar4),(longlong *)(param_1 + 0x88),param_1,
                          (uint)*(byte *)(param_1 + 2));
    if ((int)uVar9 != 0) {
      return uVar9;
    }
  }
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x11454);
  return 0xb;
}

