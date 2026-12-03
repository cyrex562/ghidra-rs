
void __floattitf(i128 a)

{
  bool bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  uint *puVar6;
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
  uint uVar17;
  uint uVar18;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint local_58 [7];
  int local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  uVar9 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar10 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar6 = (uint *)a;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((uVar10 == 0 && in_stack_00000000 == 0) && (uVar9 == 0 && in_stack_00000004 == 0)) {
    uVar10 = 0;
    uVar8 = 0;
    uVar9 = 0;
    uVar7 = 0;
  }
  else {
    uVar8 = (int)in_stack_00000004 >> 0x1f;
    uVar7 = in_stack_00000000 ^ uVar8;
    uVar12 = uVar10 ^ uVar8;
    local_58[4] = uVar12 - uVar8;
    uVar14 = uVar9 ^ uVar8;
    bVar1 = uVar14 - uVar8 < (uint)(uVar8 <= uVar12);
    local_58[5] = uVar14 - (uVar8 + (uVar8 > uVar12));
    local_58[6] = uVar7 - (uVar8 + (uVar8 >= uVar14 && !bVar1));
    local_3c = (in_stack_00000004 ^ uVar8) -
               (uVar8 + (uVar7 <= uVar8 && (uint)(uVar8 < uVar14 || bVar1) <= uVar7 - uVar8));
    uVar8 = LZCOUNT(local_58[6]) + 0x20;
    if (local_3c != 0) {
      uVar8 = LZCOUNT(local_3c);
    }
    iVar11 = LZCOUNT(local_58[4]) + 0x20;
    if (local_58[5] != 0) {
      iVar11 = LZCOUNT(local_58[5]);
    }
    if (local_58[6] == 0 && local_3c == 0) {
      uVar8 = iVar11 + 0x40;
    }
    uVar12 = uVar8 ^ 0x7f;
    if (uVar12 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_58[0] = local_58[4];
      local_58[1] = local_58[5];
      local_58[2] = local_58[6];
      local_58[3] = local_3c;
      uVar9 = 0x70 - uVar12 & 0x1f;
      iVar11 = -(0x70 - uVar12 >> 3 & 0xc);
      uVar10 = *(uint *)((int)local_58 + iVar11 + 4);
      uVar14 = *(uint *)((int)local_58 + iVar11 + 8);
      uVar8 = uVar9 ^ 0x1f;
      uVar7 = uVar10 << uVar9 | (*(uint *)((int)local_58 + iVar11) >> 1) >> uVar8;
      uVar10 = uVar14 << uVar9 | (uVar10 >> 1) >> uVar8;
      uVar15 = (*(int *)((int)local_58 + iVar11 + 0xc) << uVar9 | (uVar14 >> 1) >> uVar8) ^ 0x10000;
      uVar9 = *(uint *)((int)local_58 + iVar11) << uVar9;
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar8 = 0xe - uVar8;
      local_2c = 0;
      uVar13 = uVar8 & 0x1f;
      local_30 = 0;
      local_34 = 0;
      local_38 = 0;
      uVar7 = (uVar8 & 0x7f) >> 5;
      uVar17 = uVar13 ^ 0x1f;
      uVar18 = local_58[uVar7 + 6] >> uVar13 | (local_58[uVar7 + 7] << 1) << uVar17;
      uVar14 = local_58[uVar7 + 5] >> uVar13 | (local_58[uVar7 + 6] << 1) << uVar17;
      uVar17 = local_58[uVar7 + 4] >> uVar13 | (local_58[uVar7 + 5] << 1) << uVar17;
      bVar1 = CARRY4(uVar14,(uint)(0xfffffffe < uVar17));
      uVar14 = uVar14 + (0xfffffffe < uVar17);
      bVar3 = SUB161((undefined1  [16])a >> 0x60,0);
      bVar4 = SUB161((undefined1  [16])a >> 0x68,0);
      bVar5 = SUB161((undefined1  [16])a >> 0x70,0);
      bVar2 = SUB161((undefined1  [16])a >> 0x78,0);
      uVar16 = uVar18 + bVar1;
      uVar18 = (local_58[uVar7 + 7] >> uVar13 ^ 0x20000) + (uint)CARRY4(uVar18,(uint)bVar1);
      uVar13 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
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
      bVar3 = SUB161((undefined1  [16])a >> 0x40,0);
      bVar4 = SUB161((undefined1  [16])a >> 0x48,0);
      bVar5 = SUB161((undefined1  [16])a >> 0x50,0);
      bVar2 = SUB161((undefined1  [16])a >> 0x58,0);
      if (uVar10 != 0) {
        uVar13 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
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
      bVar3 = (byte)in_stack_00000004;
      bVar4 = (byte)(in_stack_00000004 >> 8);
      bVar5 = (byte)(in_stack_00000004 >> 0x10);
      bVar2 = (byte)(in_stack_00000004 >> 0x18);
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
                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7)) +
               0x20;
      uVar7 = uVar14 >> 1 | uVar16 * -0x80000000;
      bVar3 = (byte)in_stack_00000000;
      bVar4 = (byte)(in_stack_00000000 >> 8);
      bVar5 = (byte)(in_stack_00000000 >> 0x10);
      bVar2 = (byte)(in_stack_00000000 >> 0x18);
      if (in_stack_00000000 != 0) {
        iVar11 = LZCOUNT((uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1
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
      if (uVar10 == 0 && uVar9 == 0) {
        uVar13 = iVar11 + 0x40;
      }
      uVar15 = uVar18 >> 1;
      uVar9 = ((uint)((byte)uVar14 & 1) << 0x1f | uVar17 + 1 >> 1) &
              ~(uint)(uVar13 == (uVar8 & 0x7f));
      uVar10 = (uint)((byte)uVar18 & 1) << 0x1f | uVar16 >> 1;
    }
    uVar8 = uVar15 + uVar12 * 0x10000 + 0x3fff0000 | in_stack_00000004 & 0x80000000;
  }
  *puVar6 = uVar9;
  puVar6[1] = uVar7;
  puVar6[2] = uVar10;
  puVar6[3] = uVar8;
  return;
}

