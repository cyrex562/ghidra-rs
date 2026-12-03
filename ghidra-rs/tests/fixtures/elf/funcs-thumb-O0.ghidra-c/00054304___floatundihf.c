
f16 __floatundihf(u64 a)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  
  uVar6 = (uint)(a >> 0x20);
  uVar5 = (uint)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (a == 0) {
    return (f16)DAT_000543c8;
  }
  uVar7 = LZCOUNT(uVar5) + 0x20;
  if (uVar6 != 0) {
    uVar7 = LZCOUNT(uVar6);
  }
  uVar9 = uVar7 ^ 0x3f;
  if (uVar9 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    return (f16)(float)((uVar5 << (10 - (uVar9 & 0xf) & 0xff) ^ 0x400) + (0x4e - uVar7) * 0x400);
  }
  bVar2 = (byte)(a >> 0x20);
  bVar3 = (byte)(a >> 0x28);
  bVar4 = (byte)(a >> 0x30);
  bVar1 = (byte)(a >> 0x38);
                    /* Unresolved local var: u6 shift_amt@[???] */
  uVar10 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) << 1
                                   | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1)
                                 << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                   (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) << 1
                                   | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1)
                                 << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                   (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1) << 1
                                   | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1)
                                 << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                   (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) << 1
                                   | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1)
                                 << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20;
  bVar2 = (byte)a;
  bVar3 = (byte)(a >> 8);
  bVar4 = (byte)(a >> 0x10);
  bVar1 = (byte)(a >> 0x18);
  if (uVar5 != 0) {
    uVar10 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                      1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                   bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                     (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) <<
                                      1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                   bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
  }
  uVar8 = 0x34 - uVar7 & 0x3f;
  uVar5 = uVar5 >> uVar8 | uVar6 << (0x20 - uVar8 & 0xff);
  if (-1 < (int)(uVar8 - 0x20)) {
    uVar5 = uVar6 >> (uVar8 - 0x20 & 0xff);
  }
  if (uVar9 < 0x10) {
    return (f16)(float)((~(uint)(uVar10 == uVar8) & ((uVar5 ^ 0x800) + 1 & 0xffff) >> 1) +
                       (0x4e - uVar7) * 0x400);
  }
  return (f16)DAT_000543cc;
}

