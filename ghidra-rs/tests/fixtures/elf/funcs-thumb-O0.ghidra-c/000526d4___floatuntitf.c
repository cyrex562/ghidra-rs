
void __floatuntitf(u128 a)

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
  uint *puVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  int in_stack_00000000;
  int in_stack_00000004;
  uint local_58 [8];
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  local_58[5] = SUB164((undefined1  [16])a >> 0x60,0);
  local_58[4] = SUB164((undefined1  [16])a >> 0x40,0);
  puVar10 = (uint *)a;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((local_58[4] == 0 && in_stack_00000000 == 0) && (local_58[5] == 0 && in_stack_00000004 == 0))
  {
    uVar16 = 0;
    uVar18 = 0;
    uVar12 = 0;
    uVar19 = 0;
  }
  else {
    uVar12 = LZCOUNT(in_stack_00000000) + 0x20;
    if (in_stack_00000004 != 0) {
      uVar12 = LZCOUNT(in_stack_00000004);
    }
    iVar15 = LZCOUNT(local_58[4]) + 0x20;
    if (local_58[5] != 0) {
      iVar15 = LZCOUNT(local_58[5]);
    }
    if (in_stack_00000000 == 0 && in_stack_00000004 == 0) {
      uVar12 = iVar15 + 0x40;
    }
    uVar18 = uVar12 ^ 0x7f;
    if (uVar18 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_58[0] = local_58[4];
      local_58[1] = local_58[5];
      uVar13 = 0x70 - uVar18 & 0x1f;
      uVar20 = uVar13 ^ 0x1f;
      iVar15 = -(0x70 - uVar18 >> 3 & 0xc);
      uVar16 = *(uint *)((int)local_58 + iVar15 + 4);
      uVar14 = *(uint *)((int)local_58 + iVar15 + 8);
      uVar12 = *(uint *)((int)local_58 + iVar15) << uVar13;
      uVar19 = uVar16 << uVar13 | (*(uint *)((int)local_58 + iVar15) >> 1) >> uVar20;
      uVar16 = uVar14 << uVar13 | (uVar16 >> 1) >> uVar20;
      uVar11 = (*(int *)((int)local_58 + iVar15 + 0xc) << uVar13 | (uVar14 >> 1) >> uVar20) ^
               0x10000;
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar12 = 0xe - uVar12;
      local_2c = 0;
      local_30 = 0;
      local_34 = 0;
      local_38 = 0;
      uVar16 = (uVar12 & 0x7f) >> 5;
      uVar19 = uVar12 & 0x1f;
      uVar14 = uVar19 ^ 0x1f;
      uVar13 = local_58[uVar16 + 5] >> uVar19 | (local_58[uVar16 + 6] << 1) << uVar14;
      uVar20 = local_58[uVar16 + 6] >> uVar19 | (local_58[uVar16 + 7] << 1) << uVar14;
      uVar14 = local_58[uVar16 + 4] >> uVar19 | (local_58[uVar16 + 5] << 1) << uVar14;
      bVar1 = CARRY4(uVar13,(uint)(0xfffffffe < uVar14));
      uVar13 = uVar13 + (0xfffffffe < uVar14);
      uVar17 = uVar20 + bVar1;
      uVar16 = (local_58[uVar16 + 7] >> uVar19 ^ 0x20000) + (uint)CARRY4(uVar20,(uint)bVar1);
      bVar4 = SUB161((undefined1  [16])a >> 0x60,0);
      bVar5 = SUB161((undefined1  [16])a >> 0x68,0);
      bVar6 = SUB161((undefined1  [16])a >> 0x70,0);
      bVar2 = SUB161((undefined1  [16])a >> 0x78,0);
      bVar7 = SUB161((undefined1  [16])a >> 0x40,0);
      bVar8 = SUB161((undefined1  [16])a >> 0x48,0);
      bVar9 = SUB161((undefined1  [16])a >> 0x50,0);
      bVar3 = SUB161((undefined1  [16])a >> 0x58,0);
      uVar20 = LZCOUNT((uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1)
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
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      if (local_58[4] != 0) {
        uVar20 = LZCOUNT((uint)(byte)((((((((bVar7 & 1) << 1 | bVar7 >> 1 & 1) << 1 | bVar7 >> 2 & 1
                                          ) << 1 | bVar7 >> 3 & 1) << 1 | bVar7 >> 4 & 1) << 1 |
                                       bVar7 >> 5 & 1) << 1 | bVar7 >> 6 & 1) << 1 | bVar7 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar8 & 1) << 1 | bVar8 >> 1 & 1) << 1 |
                                                 bVar8 >> 2 & 1) << 1 | bVar8 >> 3 & 1) << 1 |
                                               bVar8 >> 4 & 1) << 1 | bVar8 >> 5 & 1) << 1 |
                                             bVar8 >> 6 & 1) << 1 | bVar8 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar9 & 1) << 1 | bVar9 >> 1 & 1) << 1 | bVar9 >> 2 & 1
                                          ) << 1 | bVar9 >> 3 & 1) << 1 | bVar9 >> 4 & 1) << 1 |
                                       bVar9 >> 5 & 1) << 1 | bVar9 >> 6 & 1) << 1 | bVar9 >> 7) <<
                         8 | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 |
                                              bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1) << 1 |
                                            bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                                          bVar3 >> 6 & 1) << 1 | bVar3 >> 7));
      }
      bVar3 = (byte)in_stack_00000004;
      bVar4 = (byte)((uint)in_stack_00000004 >> 8);
      bVar5 = (byte)((uint)in_stack_00000004 >> 0x10);
      bVar2 = (byte)((uint)in_stack_00000004 >> 0x18);
      uVar19 = uVar13 >> 1 | uVar17 * -0x80000000;
      iVar15 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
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
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      bVar3 = (byte)in_stack_00000000;
      bVar4 = (byte)((uint)in_stack_00000000 >> 8);
      bVar5 = (byte)((uint)in_stack_00000000 >> 0x10);
      bVar2 = (byte)((uint)in_stack_00000000 >> 0x18);
      if (in_stack_00000000 != 0) {
        iVar15 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
                                          ) << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                         0x18 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                                 bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                               bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                         (uint)(byte)((((((((bVar5 & 1) << 1 | bVar5 >> 1 & 1) << 1 | bVar5 >> 2 & 1
                                          ) << 1 | bVar5 >> 3 & 1) << 1 | bVar5 >> 4 & 1) << 1 |
                                       bVar5 >> 5 & 1) << 1 | bVar5 >> 6 & 1) << 1 | bVar5 >> 7) <<
                         8 | (uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7));
      }
      if (local_58[4] == 0 && local_58[5] == 0) {
        uVar20 = iVar15 + 0x40;
      }
      uVar11 = uVar16 >> 1;
      uVar16 = (uint)((byte)uVar16 & 1) << 0x1f | uVar17 >> 1;
      uVar12 = ((uint)((byte)uVar13 & 1) << 0x1f | uVar14 + 1 >> 1) &
               ~(uint)(uVar20 == (uVar12 & 0x7f));
    }
    uVar18 = uVar11 + uVar18 * 0x10000 + 0x3fff0000;
  }
  *puVar10 = uVar12;
  puVar10[1] = uVar19;
  puVar10[2] = uVar16;
  puVar10[3] = uVar18;
  return;
}

