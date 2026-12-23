
ulonglong FUN_140047a00(longlong param_1)

{
  char cVar1;
  ushort uVar2;
  uint uVar3;
  longlong lVar4;
  longlong *plVar5;
  ulonglong uVar6;
  longlong lVar7;
  
  while( true ) {
    lVar4 = *(longlong *)(param_1 + 0x88);
    if (*(char *)(lVar4 + 8) != '\0') {
      return 0;
    }
    cVar1 = *(char *)(param_1 + 0x54);
    lVar7 = (longlong)cVar1;
    if (0x12 < lVar7) break;
    uVar2 = *(ushort *)(param_1 + 0x56);
    uVar3 = *(uint *)(*(longlong *)(lVar4 + 0x50) +
                     (ulonglong)
                     (*(ushort *)(lVar4 + 0x1a) &
                     CONCAT11(*(undefined1 *)(*(longlong *)(lVar4 + 0x60) + (ulonglong)uVar2 * 2),
                              *(undefined1 *)
                               (*(longlong *)(lVar4 + 0x60) + 1 + (ulonglong)uVar2 * 2))));
    plVar5 = *(longlong **)(param_1 + 0x20);
    *(undefined2 *)(param_1 + 0x46) = 0;
    *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) & 0xf9;
    *(ushort *)(param_1 + 0x58 + lVar7 * 2) = uVar2;
    *(longlong *)(param_1 + 0x90 + lVar7 * 8) = lVar4;
    *(undefined2 *)(param_1 + 0x56) = 0;
    *(char *)(param_1 + 0x54) = cVar1 + '\x01';
    uVar6 = FUN_1400464f0(plVar5,(ulonglong)
                                 (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 |
                                 uVar3 << 0x18),(longlong *)(param_1 + 0x88),param_1,
                          (uint)*(byte *)(param_1 + 2));
    if ((int)uVar6 != 0) {
      return uVar6;
    }
  }
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x11454);
  return 0xb;
}

