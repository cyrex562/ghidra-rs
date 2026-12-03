
f16 __floattihf(i128 a)

{
  uint uVar1;
  bool bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  byte bVar9;
  byte bVar10;
  byte bVar11;
  byte bVar12;
  byte bVar13;
  byte bVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint local_48 [4];
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  uVar22 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar17 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar16 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar15 = (uint)a;
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((uVar15 == 0 && uVar17 == 0) && (uVar16 == 0 && uVar22 == 0)) {
    return (f16)DAT_00056c8c;
  }
  uVar1 = (int)uVar22 >> 0x1f;
  uVar18 = uVar15 ^ uVar1;
  uVar20 = uVar16 ^ uVar1;
  local_48[0] = uVar18 - uVar1;
  uVar21 = uVar17 ^ uVar1;
  bVar2 = uVar20 - uVar1 < (uint)(uVar1 <= uVar18);
  local_48[1] = uVar20 - (uVar1 + (uVar1 > uVar18));
  local_48[2] = uVar21 - (uVar1 + (uVar1 >= uVar20 && !bVar2));
  iVar19 = LZCOUNT(local_48[0]) + 0x20;
  uVar18 = LZCOUNT(local_48[2]) + 0x20;
  local_48[3] = (uVar22 ^ uVar1) -
                (uVar1 + (uVar21 <= uVar1 && (uint)(uVar1 < uVar20 || bVar2) <= uVar21 - uVar1));
  if (local_48[3] != 0) {
    uVar18 = LZCOUNT(local_48[3]);
  }
  if (local_48[1] != 0) {
    iVar19 = LZCOUNT(local_48[1]);
  }
  if (local_48[2] == 0 && local_48[3] == 0) {
    uVar18 = iVar19 + 0x40;
  }
  uVar22 = uVar18 ^ 0x7f;
  if (uVar22 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar15 = local_48[0] << (10 - uVar22 & 0xf) ^ 0x400;
  }
  else {
    bVar6 = SUB161((undefined1  [16])a >> 0x20,0);
    bVar7 = SUB161((undefined1  [16])a >> 0x28,0);
    bVar8 = SUB161((undefined1  [16])a >> 0x30,0);
    bVar3 = SUB161((undefined1  [16])a >> 0x38,0);
    bVar9 = SUB161((undefined1  [16])a >> 0x60,0);
    bVar10 = SUB161((undefined1  [16])a >> 0x68,0);
    bVar11 = SUB161((undefined1  [16])a >> 0x70,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x78,0);
    bVar12 = (byte)a;
    bVar13 = SUB161((undefined1  [16])a >> 8,0);
    bVar14 = SUB161((undefined1  [16])a >> 0x10,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x18,0);
    local_2c = 0;
    local_30 = 0;
    iVar19 = LZCOUNT((uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1) <<
                                      1 | bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 |
                                   bVar9 >> 5 & 1) << 1 | bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar10 & 1) << 1 | bVar10 >> 1 & 1) << 1 |
                                        bVar10 >> 2 & 1) << 1 | bVar10 >> 3 & 1) << 1 |
                                      bVar10 >> 4 & 1) << 1 | bVar10 >> 5 & 1) << 1 |
                                    bVar10 >> 6 & 1) << 1 | bVar10 >> 7) << 0x10 |
                     (uint)(byte)((((((((bVar11 & 1) << 1 | bVar11 >> 1 & 1) << 1 | bVar11 >> 2 & 1)
                                      << 1 | bVar11 >> 3 & 1) << 1 | bVar11 >> 4 & 1) << 1 |
                                   bVar11 >> 5 & 1) << 1 | bVar11 >> 6 & 1) << 1 | bVar11 >> 7) << 8
                     | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7)) +
             0x20;
    local_34 = 0;
    local_38 = 0;
    uVar20 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1) <<
                                      1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                   bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1)
                                        << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                     bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                               bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                             bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                           bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 8 |
                     (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
                                      1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                   bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) + 0x20
    ;
    if (uVar15 != 0) {
      uVar20 = LZCOUNT((uint)(byte)((((((((bVar12 & 1) << 1 | bVar12 >> 1 & 1) << 1 |
                                        bVar12 >> 2 & 1) << 1 | bVar12 >> 3 & 1) << 1 |
                                      bVar12 >> 4 & 1) << 1 | bVar12 >> 5 & 1) << 1 |
                                    bVar12 >> 6 & 1) << 1 | bVar12 >> 7) << 0x18 |
                       (uint)(byte)((((((((bVar13 & 1) << 1 | bVar13 >> 1 & 1) << 1 |
                                        bVar13 >> 2 & 1) << 1 | bVar13 >> 3 & 1) << 1 |
                                      bVar13 >> 4 & 1) << 1 | bVar13 >> 5 & 1) << 1 |
                                    bVar13 >> 6 & 1) << 1 | bVar13 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar14 & 1) << 1 | bVar14 >> 1 & 1) << 1 |
                                        bVar14 >> 2 & 1) << 1 | bVar14 >> 3 & 1) << 1 |
                                      bVar14 >> 4 & 1) << 1 | bVar14 >> 5 & 1) << 1 |
                                    bVar14 >> 6 & 1) << 1 | bVar14 >> 7) << 8 |
                       (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1)
                                        << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                     bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7));
    }
    uVar21 = 0x74 - uVar18;
    bVar4 = SUB161((undefined1  [16])a >> 0x40,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x48,0);
    bVar6 = SUB161((undefined1  [16])a >> 0x50,0);
    bVar3 = SUB161((undefined1  [16])a >> 0x58,0);
    if (uVar17 != 0) {
      iVar19 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8
                       | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
    }
    if (uVar15 == 0 && uVar16 == 0) {
      uVar20 = iVar19 + 0x40;
    }
    uVar15 = (uVar21 & 0x7f) >> 5;
    if (0xf < uVar22) {
      return (f16)(float)(uVar1 & 0xffff8000 | 0x7c00);
    }
    uVar15 = ~(uint)(uVar20 == (uVar21 & 0x7f)) &
             (((local_48[uVar15] >> (uVar21 & 0x1f) |
               (local_48[uVar15 + 1] << 1) << (uVar21 & 0x1f ^ 0x1f)) ^ 0x800) + 1 & 0xffff) >> 1;
  }
  return (f16)(float)(uVar15 + (-0x72 - uVar18) * 0x400 | uVar1 & 0xffff8000);
}

