
f64 __floattidf(i128 a)

{
  bool bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint auStack_48 [4];
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  uVar9 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar8 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar7 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar6 = (uint)a;
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((uVar6 == 0 && uVar8 == 0) && (uVar7 == 0 && uVar9 == 0)) {
    return 0.0;
  }
  uVar16 = (int)uVar9 >> 0x1f;
  uVar10 = uVar6 ^ uVar16;
  uVar12 = uVar7 ^ uVar16;
  auStack_48[0] = uVar10 - uVar16;
  uVar15 = uVar8 ^ uVar16;
  bVar1 = uVar12 - uVar16 < (uint)(uVar16 <= uVar10);
  auStack_48[1] = uVar12 - (uVar16 + (uVar16 > uVar10));
  auStack_48[2] = uVar15 - (uVar16 + (uVar16 >= uVar12 && !bVar1));
  auStack_48[3] =
       (uVar9 ^ uVar16) -
       (uVar16 + (uVar15 <= uVar16 && (uint)(uVar16 < uVar12 || bVar1) <= uVar15 - uVar16));
  uVar16 = LZCOUNT(auStack_48[2]) + 0x20;
  if (auStack_48[3] != 0) {
    uVar16 = LZCOUNT(auStack_48[3]);
  }
  iVar11 = LZCOUNT(auStack_48[0]) + 0x20;
  if (auStack_48[1] != 0) {
    iVar11 = LZCOUNT(auStack_48[1]);
  }
  if (auStack_48[2] == 0 && auStack_48[3] == 0) {
    uVar16 = iVar11 + 0x40;
  }
  uVar10 = uVar16 ^ 0x7f;
  if (uVar10 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar7 = 0x34 - uVar10 & 0x3f;
    uVar6 = auStack_48[0] << uVar7;
    uVar12 = auStack_48[0] >> (0x20 - uVar7 & 0xff) | auStack_48[1] << uVar7;
    if (-1 < (int)(uVar7 - 0x20)) {
      uVar12 = auStack_48[0] << (uVar7 - 0x20 & 0xff);
      uVar6 = 0;
    }
    uVar12 = uVar12 ^ 0x100000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    uVar16 = 0x4a - uVar16;
    local_2c = 0;
    bVar3 = SUB161((undefined1  [16])a >> 0x60,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x68,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x70,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x78,0);
    local_30 = 0;
    local_34 = 0;
    iVar11 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
                                      1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                   bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                     (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                      1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                   bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20
    ;
    local_38 = 0;
    uVar12 = (uVar16 & 0x7f) >> 5;
    uVar13 = uVar16 & 0x1f;
    uVar15 = auStack_48[uVar12] >> uVar13 | (auStack_48[uVar12 + 1] << 1) << (uVar13 ^ 0x1f);
    bVar3 = SUB161((undefined1  [16])a >> 0x20,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x28,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x30,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x38,0);
    uVar13 = ((auStack_48[uVar12 + 1] >> uVar13 | (auStack_48[uVar12 + 2] << 1) << (uVar13 ^ 0x1f))
             ^ 0x200000) + (uint)(0xfffffffe < uVar15);
    uVar14 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
                                      1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                   bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8 |
                     (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                      1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                   bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20
    ;
    bVar3 = (byte)a;
    bVar4 = SUB161((undefined1  [16])a >> 8,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x10,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x18,0);
    uVar12 = uVar13 >> 1;
    if (uVar6 != 0) {
      uVar14 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
    }
    bVar3 = SUB161((undefined1  [16])a >> 0x40,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x48,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x50,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x58,0);
    if (uVar8 != 0) {
      iVar11 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                               bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                             bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                           bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
    }
    if (uVar6 == 0 && uVar7 == 0) {
      uVar14 = iVar11 + 0x40;
    }
    uVar6 = ((uint)((byte)uVar13 & 1) << 0x1f | uVar15 + 1 >> 1) &
            ~(uint)(uVar14 == (uVar16 & 0x7f));
  }
  return (f64)CONCAT44(uVar12 + uVar10 * 0x100000 + 0x3ff00000 | uVar9 & 0x80000000,uVar6);
}

