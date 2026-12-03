
f16 __floatdihf(i64 a)

{
  uint uVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  
  uVar12 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (a == 0) {
    return (f16)DAT_00056d6c;
  }
  uVar1 = (int)uVar12 >> 0x1f;
  uVar11 = (uint)a ^ uVar1;
  uVar15 = uVar11 - uVar1;
  uVar11 = (uVar12 ^ uVar1) - (uVar1 + (uVar11 < uVar1));
  uVar12 = LZCOUNT(uVar15) + 0x20;
  if (uVar11 != 0) {
    uVar12 = LZCOUNT(uVar11);
  }
  uVar14 = uVar12 ^ 0x3f;
  if (uVar14 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar11 = uVar15 << (10 - (uVar14 & 0xf) & 0xff) ^ 0x400;
  }
  else {
    bVar4 = (byte)((ulonglong)a >> 0x20);
    bVar5 = (byte)((ulonglong)a >> 0x28);
    bVar6 = (byte)((ulonglong)a >> 0x30);
    bVar2 = (byte)((ulonglong)a >> 0x38);
                    /* Unresolved local var: u6 shift_amt@[???] */
    bVar7 = (byte)a;
    bVar8 = (byte)((ulonglong)a >> 8);
    bVar9 = (byte)((ulonglong)a >> 0x10);
    bVar3 = (byte)((ulonglong)a >> 0x18);
    uVar10 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1) <<
                                      1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                   bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 |
                                               bVar6 >> 2 & 1) << 1 | bVar6 >> 3 & 1) << 1 |
                                             bVar6 >> 4 & 1) << 1 | bVar6 >> 5 & 1) << 1 |
                                           bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8 |
                     (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                      1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                   bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20
    ;
    if ((uint)a != 0) {
      uVar10 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1)
                                        << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                     bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                               bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                             bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                           bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1)
                                        << 1 | bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 |
                                     bVar9 >> 5 & 1) << 1 | bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 8
                       | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
    }
    uVar13 = 0x34 - uVar12 & 0x3f;
    uVar15 = uVar15 >> uVar13 | uVar11 << (0x20 - uVar13 & 0xff);
    if (-1 < (int)(uVar13 - 0x20)) {
      uVar15 = uVar11 >> (uVar13 - 0x20 & 0xff);
    }
    if (0xf < uVar14) {
      return (f16)(float)(uVar1 & 0xffff8000 | 0x7c00);
    }
    uVar11 = ~(uint)(uVar10 == uVar13) & ((uVar15 ^ 0x800) + 1 & 0xffff) >> 1;
  }
  return (f16)(float)(uVar11 + (0x4e - uVar12) * 0x400 | uVar1 & 0xffff8000);
}

