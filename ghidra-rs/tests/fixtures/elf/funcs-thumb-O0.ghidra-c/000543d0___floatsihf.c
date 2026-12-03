
f16 __floatsihf(i32 a)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    return (f16)DAT_00054478;
  }
  uVar5 = a;
  if (a < 0) {
    uVar5 = -a;
  }
  uVar6 = LZCOUNT(uVar5);
  uVar7 = a >> 0x1f & 0xffff8000;
  uVar8 = uVar6 ^ 0x1f;
  if (uVar8 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar5 = uVar5 << (10 - (uVar8 & 0xf) & 0xff) ^ 0x400;
  }
  else {
    if (0xf < uVar8) {
      return (f16)(float)(uVar7 | 0x7c00);
    }
    bVar2 = (byte)a;
    bVar3 = (byte)((uint)a >> 8);
    bVar4 = (byte)((uint)a >> 0x10);
    bVar1 = (byte)((uint)a >> 0x18);
    uVar8 = 0x14 - uVar6 & 0x1f;
    uVar5 = ~(uint)(LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                             bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                           bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                         bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                            (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                             bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                           bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                         bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                            (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                             bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                           bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                         bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                            (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                             bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                           bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                         bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) == uVar8) &
            ((uVar5 >> uVar8 ^ 0x800) + 1 & 0xffff) >> 1;
  }
  return (f16)(float)(uVar5 + (0x2e - uVar6) * 0x400 | uVar7);
}

