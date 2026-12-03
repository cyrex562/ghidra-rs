
void __floatuntixf(u128 a)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  byte bVar6;
  byte bVar7;
  byte bVar8;
  uint *puVar9;
  uint uVar10;
  ushort uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  int in_stack_00000000;
  int in_stack_00000004;
  uint local_58 [8];
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  local_58[5] = SUB164((undefined1  [16])a >> 0x60,0);
  local_58[4] = SUB164((undefined1  [16])a >> 0x40,0);
  puVar9 = (uint *)a;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((local_58[4] == 0 && in_stack_00000000 == 0) && (local_58[5] == 0 && in_stack_00000004 == 0))
  {
    *(undefined2 *)(puVar9 + 2) = 0;
    *puVar9 = 0;
    puVar9[1] = 0;
    return;
  }
  uVar13 = LZCOUNT(in_stack_00000000) + 0x20;
  if (in_stack_00000004 != 0) {
    uVar13 = LZCOUNT(in_stack_00000004);
  }
  iVar15 = LZCOUNT(local_58[4]) + 0x20;
  if (local_58[5] != 0) {
    iVar15 = LZCOUNT(local_58[5]);
  }
  if (in_stack_00000000 == 0 && in_stack_00000004 == 0) {
    uVar13 = iVar15 + 0x40;
  }
  if ((uVar13 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_58[0] = local_58[4];
    local_58[1] = local_58[5];
    uVar16 = (uVar13 ^ 0x40) & 0x1f;
    iVar15 = -((uVar13 ^ 0x40) >> 3 & 0xc);
    uVar12 = *(uint *)((int)local_58 + iVar15 + 4);
    uVar10 = *(uint *)((int)local_58 + iVar15) << uVar16;
    uVar14 = uVar12 << uVar16 | (*(uint *)((int)local_58 + iVar15) >> 1) >> (uVar16 ^ 0x1f);
    uVar11 = (ushort)(*(int *)((int)local_58 + iVar15 + 8) << uVar16) |
             (ushort)((uVar12 >> 1) >> (uVar16 ^ 0x1f));
  }
  else {
    bVar2 = (byte)in_stack_00000004;
    bVar3 = (byte)((uint)in_stack_00000004 >> 8);
    bVar4 = (byte)((uint)in_stack_00000004 >> 0x10);
    bVar1 = (byte)((uint)in_stack_00000004 >> 0x18);
                    /* Unresolved local var: bool exact_tie@[???] */
    local_2c = 0;
    local_30 = 0;
    iVar15 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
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
    local_34 = 0;
    local_38 = 0;
    uVar10 = uVar13 ^ 0x3f;
    uVar19 = uVar10 & 0x1f;
    uVar14 = (uVar10 & 0x7f) >> 5;
    uVar18 = uVar19 ^ 0x1f;
    uVar12 = local_58[uVar14 + 5] >> uVar19 | (local_58[uVar14 + 6] << 1) << uVar18;
    uVar17 = local_58[uVar14 + 4] >> uVar19 | (local_58[uVar14 + 5] << 1) << uVar18;
    uVar16 = uVar12 + (0xfffffffe < uVar17);
    uVar12 = (local_58[uVar14 + 6] >> uVar19 | (local_58[uVar14 + 7] << 1) << uVar18) +
             (uint)CARRY4(uVar12,(uint)(0xfffffffe < uVar17));
    uVar14 = uVar16 >> 1 | uVar12 * -0x80000000;
    bVar3 = SUB161((undefined1  [16])a >> 0x60,0);
    bVar4 = SUB161((undefined1  [16])a >> 0x68,0);
    bVar5 = SUB161((undefined1  [16])a >> 0x70,0);
    bVar1 = SUB161((undefined1  [16])a >> 0x78,0);
    bVar6 = SUB161((undefined1  [16])a >> 0x40,0);
    bVar7 = SUB161((undefined1  [16])a >> 0x48,0);
    bVar8 = SUB161((undefined1  [16])a >> 0x50,0);
    bVar2 = SUB161((undefined1  [16])a >> 0x58,0);
    uVar18 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) <<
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
    if (local_58[4] != 0) {
      uVar18 = LZCOUNT((uint)(byte)((((((((bVar6 & 1) << 1 | bVar6 >> 1 & 1) << 1 | bVar6 >> 2 & 1)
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
    bVar2 = (byte)in_stack_00000000;
    bVar3 = (byte)((uint)in_stack_00000000 >> 8);
    bVar4 = (byte)((uint)in_stack_00000000 >> 0x10);
    bVar1 = (byte)((uint)in_stack_00000000 >> 0x18);
    if (in_stack_00000000 != 0) {
      iVar15 = LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1)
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
    if (local_58[4] == 0 && local_58[5] == 0) {
      uVar18 = iVar15 + 0x40;
    }
    uVar10 = ((uint)((byte)uVar16 & 1) << 0x1f | uVar17 + 1 >> 1) &
             ~(uint)(uVar18 == (uVar10 & 0x7f));
    uVar11 = (ushort)((uVar12 & 0xffff) >> 1);
  }
  *(ushort *)(puVar9 + 2) = (short)(uVar13 ^ 0x7f) + uVar11 + 0x3fff;
  *puVar9 = uVar10;
  puVar9[1] = uVar14 | 0x80000000;
  return;
}

