
f32 __aeabi_l2f(i64 a)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  
  uVar10 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
  if (a == 0) {
    return DAT_0005683c;
  }
  uVar13 = (int)uVar10 >> 0x1f;
  uVar12 = (uint)a ^ uVar13;
  uVar15 = uVar12 - uVar13;
  uVar14 = LZCOUNT(uVar15) + 0x20;
  uVar13 = (uVar10 ^ uVar13) - (uVar13 + (uVar12 < uVar13));
  if (uVar13 != 0) {
    uVar14 = LZCOUNT(uVar13);
  }
  uVar12 = uVar14 ^ 0x3f;
  if (uVar12 < 0x18) {
                    /* Unresolved local var: u5 shift_amt@[???] */
    uVar9 = uVar15 << (0x17 - uVar12 & 0xff) ^ 0x800000;
  }
  else {
    bVar3 = (byte)((ulonglong)a >> 0x20);
    bVar4 = (byte)((ulonglong)a >> 0x28);
    bVar5 = (byte)((ulonglong)a >> 0x30);
    bVar1 = (byte)((ulonglong)a >> 0x38);
                    /* Unresolved local var: u6 shift_amt@[???] */
    bVar6 = (byte)a;
    bVar7 = (byte)((ulonglong)a >> 8);
    bVar8 = (byte)((ulonglong)a >> 0x10);
    bVar2 = (byte)((ulonglong)a >> 0x18);
    uVar11 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
                                      1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                   bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                     (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) <<
                                      1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                   bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20
    ;
    if ((uint)a != 0) {
      uVar11 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 |
                                               bVar7 >> 2 & 1) << 1 | bVar7 >> 3 & 1) << 1 |
                                             bVar7 >> 4 & 1) << 1 | bVar7 >> 5 & 1) << 1 |
                                           bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1)
                                        << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                     bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
    }
    uVar14 = 0x27 - uVar14 & 0x3f;
    uVar9 = 0xffffffff;
    if (uVar11 == uVar14) {
      uVar9 = 0xfffffffe;
    }
    uVar15 = uVar15 >> uVar14 | uVar13 << (0x20 - uVar14 & 0xff);
    if (-1 < (int)(uVar14 - 0x20)) {
      uVar15 = uVar13 >> (uVar14 - 0x20 & 0xff);
    }
    uVar9 = uVar9 & (uVar15 ^ 0x1000000) + 1 >> 1;
  }
  return (f32)(uVar9 + uVar12 * 0x800000 + 0x3f800000 | uVar10 & 0x80000000);
}

