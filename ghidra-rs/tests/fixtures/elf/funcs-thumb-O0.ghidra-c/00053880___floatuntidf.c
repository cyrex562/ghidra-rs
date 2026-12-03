
f64 __floatuntidf(u128 a)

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
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint local_48 [4];
  undefined4 uStack_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  local_48[3] = SUB164((undefined1  [16])a >> 0x60,0);
  local_48[2] = SUB164((undefined1  [16])a >> 0x40,0);
  local_48[1] = SUB164((undefined1  [16])a >> 0x20,0);
  local_48[0] = (uint)a;
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((local_48[0] == 0 && local_48[2] == 0) && (local_48[1] == 0 && local_48[3] == 0)) {
    return 0.0;
  }
  uVar15 = LZCOUNT(local_48[2]) + 0x20;
  if (local_48[3] != 0) {
    uVar15 = LZCOUNT(local_48[3]);
  }
  iVar13 = LZCOUNT(local_48[0]) + 0x20;
  if (local_48[1] != 0) {
    iVar13 = LZCOUNT(local_48[1]);
  }
  if (local_48[2] == 0 && local_48[3] == 0) {
    uVar15 = iVar13 + 0x40;
  }
  uVar14 = uVar15 ^ 0x7f;
  if (uVar14 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar10 = 0x34 - uVar14 & 0x3f;
    uVar15 = local_48[0] << uVar10;
    uVar9 = local_48[0] >> (0x20 - uVar10 & 0xff) | local_48[1] << uVar10;
    if (-1 < (int)(uVar10 - 0x20)) {
      uVar9 = local_48[0] << (uVar10 - 0x20 & 0xff);
      uVar15 = 0;
    }
    uVar9 = uVar9 ^ 0x100000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    uVar15 = 0x4a - uVar15;
    uStack_38 = 0;
    uVar12 = uVar15 & 0x1f;
    local_2c = 0;
    local_30 = 0;
    bVar2 = SUB161((undefined1  [16])a >> 0x60,0);
    bVar3 = SUB161((undefined1  [16])a >> 0x68,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x70,0);
    bVar1 = SUB161((undefined1  [16])a >> 0x78,0);
    local_34 = 0;
    uVar9 = (uVar15 & 0x7f) >> 5;
    iVar13 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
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
                                   bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) + 0x20
    ;
    uVar10 = local_48[uVar9] >> uVar12 | (local_48[uVar9 + 1] << 1) << (uVar12 ^ 0x1f);
    uVar12 = ((local_48[uVar9 + 1] >> uVar12 | (local_48[uVar9 + 2] << 1) << (uVar12 ^ 0x1f)) ^
             0x200000) + (uint)(0xfffffffe < uVar10);
    bVar3 = SUB161((undefined1  [16])a >> 0x20,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x28,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x30,0);
    bVar1 = SUB161((undefined1  [16])a >> 0x38,0);
    bVar6 = (byte)a;
    bVar7 = SUB161((undefined1  [16])a >> 8,0);
    bVar8 = SUB161((undefined1  [16])a >> 0x10,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x18,0);
    uVar9 = uVar12 >> 1;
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
    if (local_48[0] != 0) {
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
    bVar2 = SUB161((undefined1  [16])a >> 0x40,0);
    bVar3 = SUB161((undefined1  [16])a >> 0x48,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x50,0);
    bVar1 = SUB161((undefined1  [16])a >> 0x58,0);
    if (local_48[2] != 0) {
      iVar13 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
                                        << 1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                     bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                               bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                             bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                           bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
    }
    if (local_48[0] == 0 && local_48[1] == 0) {
      uVar11 = iVar13 + 0x40;
    }
    uVar15 = ((uint)((byte)uVar12 & 1) << 0x1f | uVar10 + 1 >> 1) &
             ~(uint)(uVar11 == (uVar15 & 0x7f));
  }
  return (f64)CONCAT44(uVar9 + uVar14 * 0x100000 + 0x3ff00000,uVar15);
}

