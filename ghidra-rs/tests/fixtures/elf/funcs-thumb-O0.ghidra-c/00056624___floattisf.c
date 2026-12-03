
f32 __floattisf(i128 a)

{
  bool bVar1;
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
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint local_48 [4];
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  uVar13 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar12 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar11 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar10 = (uint)a;
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((uVar10 == 0 && uVar12 == 0) && (uVar11 == 0 && uVar13 == 0)) {
    return DAT_00056778;
  }
  uVar16 = (int)uVar13 >> 0x1f;
  uVar15 = uVar10 ^ uVar16;
  uVar17 = uVar11 ^ uVar16;
  local_48[0] = uVar15 - uVar16;
  uVar18 = uVar12 ^ uVar16;
  bVar1 = uVar17 - uVar16 < (uint)(uVar16 <= uVar15);
  local_48[1] = uVar17 - (uVar16 + (uVar16 > uVar15));
  local_48[2] = uVar18 - (uVar16 + (uVar16 >= uVar17 && !bVar1));
  iVar14 = LZCOUNT(local_48[0]) + 0x20;
  uVar15 = LZCOUNT(local_48[2]) + 0x20;
  local_48[3] = (uVar13 ^ uVar16) -
                (uVar16 + (uVar18 <= uVar16 && (uint)(uVar16 < uVar17 || bVar1) <= uVar18 - uVar16))
  ;
  if (local_48[3] != 0) {
    uVar15 = LZCOUNT(local_48[3]);
  }
  if (local_48[1] != 0) {
    iVar14 = LZCOUNT(local_48[1]);
  }
  if (local_48[2] == 0 && local_48[3] == 0) {
    uVar15 = iVar14 + 0x40;
  }
  if ((uVar15 ^ 0x7f) < 0x18) {
    uVar10 = local_48[0] << (0x17 - (uVar15 ^ 0x7f) & 0xff) ^ 0x800000;
  }
  else {
    uVar17 = 0x67 - uVar15;
    bVar4 = SUB161((undefined1  [16])a >> 0x20,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x28,0);
    bVar6 = SUB161((undefined1  [16])a >> 0x30,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x38,0);
    bVar7 = SUB161((undefined1  [16])a >> 0x60,0);
    bVar8 = SUB161((undefined1  [16])a >> 0x68,0);
    bVar9 = SUB161((undefined1  [16])a >> 0x70,0);
    bVar3 = SUB161((undefined1  [16])a >> 0x78,0);
    local_2c = 0;
    local_30 = 0;
    uVar16 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1) <<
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
    local_34 = 0;
    local_38 = 0;
    bVar4 = (byte)a;
    bVar5 = SUB161((undefined1  [16])a >> 8,0);
    bVar6 = SUB161((undefined1  [16])a >> 0x10,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x18,0);
    if (uVar10 != 0) {
      uVar16 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8
                       | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1
                                          ) << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
    }
    uVar18 = (uVar17 & 0x7f) >> 5;
    iVar14 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1) <<
                                      1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                   bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1)
                                        << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                     bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 |
                                               bVar9 >> 2 & 1) << 1 | bVar9 >> 3 & 1) << 1 |
                                             bVar9 >> 4 & 1) << 1 | bVar9 >> 5 & 1) << 1 |
                                           bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 8 |
                     (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
                                      1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                   bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) + 0x20
    ;
    bVar3 = SUB161((undefined1  [16])a >> 0x40,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x48,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x50,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x58,0);
    if (uVar12 != 0) {
      iVar14 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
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
    if (uVar10 == 0 && uVar11 == 0) {
      uVar16 = iVar14 + 0x40;
    }
    uVar10 = 0xffffffff;
    if (uVar16 == (uVar17 & 0x7f)) {
      uVar10 = 0xfffffffe;
    }
    uVar10 = uVar10 & ((local_48[uVar18] >> (uVar17 & 0x1f) |
                       (local_48[uVar18 + 1] << 1) << (uVar17 & 0x1f ^ 0x1f)) ^ 0x1000000) + 1 >> 1;
  }
  return (f32)(uVar10 + (-uVar15 - 2 & 0xff) * 0x800000 | uVar13 & 0x80000000);
}

