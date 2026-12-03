
f32 __floatuntisf(u128 a)

{
  byte bVar1;
  byte bVar2;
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
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint local_38 [4];
  undefined4 uStack_28;
  undefined4 local_24;
  undefined4 local_20;
  undefined4 local_1c;
  
  local_38[3] = SUB164((undefined1  [16])a >> 0x60,0);
  local_38[2] = SUB164((undefined1  [16])a >> 0x40,0);
  local_38[1] = SUB164((undefined1  [16])a >> 0x20,0);
  local_38[0] = (uint)a;
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((local_38[0] == 0 && local_38[2] == 0) && (local_38[1] == 0 && local_38[3] == 0)) {
    return DAT_00053e54;
  }
  uVar16 = LZCOUNT(local_38[2]) + 0x20;
  if (local_38[3] != 0) {
    uVar16 = LZCOUNT(local_38[3]);
  }
  iVar17 = LZCOUNT(local_38[0]) + 0x20;
  if (local_38[1] != 0) {
    iVar17 = LZCOUNT(local_38[1]);
  }
  if (local_38[2] == 0 && local_38[3] == 0) {
    uVar16 = iVar17 + 0x40;
  }
  if ((uVar16 ^ 0x7f) < 0x18) {
    uVar13 = local_38[0] << (0x17 - (uVar16 ^ 0x7f) & 0xff) ^ 0x800000;
  }
  else {
    uStack_28 = 0;
    bVar4 = (byte)a;
    bVar5 = SUB161((undefined1  [16])a >> 8,0);
    bVar6 = SUB161((undefined1  [16])a >> 0x10,0);
    bVar1 = SUB161((undefined1  [16])a >> 0x18,0);
    local_1c = 0;
    local_20 = 0;
    bVar7 = SUB161((undefined1  [16])a >> 0x60,0);
    bVar8 = SUB161((undefined1  [16])a >> 0x68,0);
    bVar9 = SUB161((undefined1  [16])a >> 0x70,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x78,0);
    local_24 = 0;
    bVar10 = SUB161((undefined1  [16])a >> 0x20,0);
    bVar11 = SUB161((undefined1  [16])a >> 0x28,0);
    bVar12 = SUB161((undefined1  [16])a >> 0x30,0);
    bVar3 = SUB161((undefined1  [16])a >> 0x38,0);
    uVar14 = LZCOUNT((uint)(byte)((((((((bVar10 & 1) << 1 | bVar10 >> 1 & 1) << 1 | bVar10 >> 2 & 1)
                                      << 1 | bVar10 >> 3 & 1) << 1 | bVar10 >> 4 & 1) << 1 |
                                   bVar10 >> 5 & 1) << 1 | bVar10 >> 6 & 1) << 1 | bVar10 >> 7) <<
                     0x18 | (uint)(byte)((((((((bVar11 & 1) << 1 | bVar11 >> 1 & 1) << 1 |
                                             bVar11 >> 2 & 1) << 1 | bVar11 >> 3 & 1) << 1 |
                                           bVar11 >> 4 & 1) << 1 | bVar11 >> 5 & 1) << 1 |
                                         bVar11 >> 6 & 1) << 1 | bVar11 >> 7) << 0x10 |
                     (uint)(byte)((((((((bVar12 & 1) << 1 | bVar12 >> 1 & 1) << 1 | bVar12 >> 2 & 1)
                                      << 1 | bVar12 >> 3 & 1) << 1 | bVar12 >> 4 & 1) << 1 |
                                   bVar12 >> 5 & 1) << 1 | bVar12 >> 6 & 1) << 1 | bVar12 >> 7) << 8
                     | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                        << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                     bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)) +
             0x20;
    if (local_38[0] != 0) {
      uVar14 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
                                        << 1 | bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 |
                                     bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 | bVar4 >> 7) <<
                       0x18 | (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 |
                                               bVar5 >> 2 & 1) << 1 | bVar5 >> 3 & 1) << 1 |
                                             bVar5 >> 4 & 1) << 1 | bVar5 >> 5 & 1) << 1 |
                                           bVar5 >> 6 & 1) << 1 | bVar5 >> 7) << 0x10 |
                       (uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
                                        << 1 | bVar6 >> 3 & 1) << 1 | bVar6 >> 4 & 1) << 1 |
                                     bVar6 >> 5 & 1) << 1 | bVar6 >> 6 & 1) << 1 | bVar6 >> 7) << 8
                       | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1
                                          ) << 1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7));
    }
    uVar18 = 0x67 - uVar16;
    iVar17 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1) <<
                                      1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                   bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) << 0x18
                     | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 | bVar8 >> 2 & 1)
                                        << 1 | bVar8 >> 3 & 1) << 1 | bVar8 >> 4 & 1) << 1 |
                                     bVar8 >> 5 & 1) << 1 | bVar8 >> 6 & 1) << 1 | bVar8 >> 7) <<
                       0x10 | (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 |
                                               bVar9 >> 2 & 1) << 1 | bVar9 >> 3 & 1) << 1 |
                                             bVar9 >> 4 & 1) << 1 | bVar9 >> 5 & 1) << 1 |
                                           bVar9 >> 6 & 1) << 1 | bVar9 >> 7) << 8 |
                     (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                      1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                   bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) + 0x20
    ;
    uVar15 = (uVar18 & 0x7f) >> 5;
    bVar2 = SUB161((undefined1  [16])a >> 0x40,0);
    bVar3 = SUB161((undefined1  [16])a >> 0x48,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x50,0);
    bVar1 = SUB161((undefined1  [16])a >> 0x58,0);
    if (local_38[2] != 0) {
      iVar17 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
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
    if (local_38[0] == 0 && local_38[1] == 0) {
      uVar14 = iVar17 + 0x40;
    }
    uVar13 = 0xffffffff;
    if (uVar14 == (uVar18 & 0x7f)) {
      uVar13 = 0xfffffffe;
    }
    uVar13 = uVar13 & ((local_38[uVar15] >> (uVar18 & 0x1f) |
                       (local_38[uVar15 + 1] << 1) << (uVar18 & 0x1f ^ 0x1f)) ^ 0x1000000) + 1 >> 1;
  }
  return (f32)(uVar13 + (-uVar16 - 2 & 0xff) * 0x800000);
}

