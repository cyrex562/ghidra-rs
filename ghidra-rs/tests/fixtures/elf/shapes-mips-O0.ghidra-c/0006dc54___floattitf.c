
void __floattitf(i128 a)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint *puVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint local_48 [13];
  
  uVar6 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar2 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar5 = (uint *)a;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((uVar2 == 0 && in_stack_00000010 == 0) && (uVar6 == 0 && in_stack_00000014 == 0)) {
    uVar7 = 0;
    uVar2 = 0;
    uVar6 = 0;
    uVar8 = 0;
  }
  else {
    uVar7 = (uint)(uVar6 != 0);
    if (uVar6 == 0) {
      uVar7 = (uint)(uVar2 != 0);
    }
    bVar1 = (int)in_stack_00000014 < 0;
    local_48[7] = in_stack_00000014;
    local_48[6] = in_stack_00000010;
    if (bVar1) {
      local_48[7] = -(in_stack_00000014 + (in_stack_00000010 != 0) +
                     (uint)(-in_stack_00000010 < uVar7));
      local_48[6] = -in_stack_00000010 - uVar7;
    }
    local_48[5] = uVar6;
    if (bVar1) {
      local_48[5] = -(uVar6 + (uVar2 != 0));
    }
    local_48[4] = uVar2;
    if (bVar1) {
      local_48[4] = -uVar2;
    }
    uVar7 = LZCOUNT(local_48[6]) + 0x20;
    if (local_48[7] != 0) {
      uVar7 = LZCOUNT(local_48[7]);
    }
    iVar3 = LZCOUNT(local_48[4]) + 0x20;
    if (local_48[5] != 0) {
      iVar3 = LZCOUNT(local_48[5]);
    }
    uVar9 = iVar3 + 0x40;
    if (local_48[6] != 0 || local_48[7] != 0) {
      uVar9 = uVar7;
    }
    uVar4 = uVar9 ^ 0x7f;
    if (uVar4 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_48[1] = local_48[5];
      local_48[0] = local_48[4];
      local_48[2] = local_48[6];
      local_48[3] = local_48[7];
      uVar2 = 0x70 - uVar4;
      uVar9 = uVar2 & 0x1f ^ 0x1f;
      iVar3 = -(uVar2 >> 3 & 0xc);
      uVar7 = *(uint *)((int)local_48 + iVar3 + 4);
      uVar6 = *(uint *)((int)local_48 + iVar3 + 8);
      uVar8 = uVar7 << (uVar2 & 0x1f) | (*(uint *)((int)local_48 + iVar3) >> 1) >> uVar9;
      uVar7 = uVar6 << (uVar2 & 0x1f) | (uVar7 >> 1) >> uVar9;
      uVar9 = (*(int *)((int)local_48 + iVar3 + 0xc) << (uVar2 & 0x1f) | (uVar6 >> 1) >> uVar9) ^
              0x10000;
      uVar6 = *(uint *)((int)local_48 + iVar3) << (uVar2 & 0x1f);
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      local_48[0xb] = 0;
      local_48[10] = 0;
      local_48[9] = 0;
      local_48[8] = 0;
      uVar9 = 0xe - uVar9;
      uVar8 = uVar9 >> 3 & 0xc;
      uVar14 = uVar9 & 0x1f ^ 0x1f;
      uVar7 = 0x40 - LZCOUNT(~uVar6 & uVar6 - 1);
      if (uVar2 != 0) {
        uVar7 = 0x20 - LZCOUNT(~uVar2 & uVar2 - 1);
      }
      uVar12 = *(uint *)((int)local_48 + uVar8 + 0x14);
      uVar15 = *(uint *)((int)local_48 + uVar8 + 0x18);
      uVar11 = *(uint *)((int)local_48 + uVar8 + 0x1c);
      iVar3 = 0x40 - LZCOUNT(~in_stack_00000014 & in_stack_00000014 - 1);
      if (in_stack_00000010 != 0) {
        iVar3 = 0x20 - LZCOUNT(~in_stack_00000010 & in_stack_00000010 - 1);
      }
      uVar10 = (*(uint *)((int)local_48 + uVar8 + 0x10) >> (uVar9 & 0x1f) | (uVar12 << 1) << uVar14)
               + 1;
      uVar13 = (uVar12 >> (uVar9 & 0x1f) | (uVar15 << 1) << uVar14) + (uint)(uVar10 == 0);
      uVar12 = iVar3 + 0x40;
      if (uVar2 != 0 || uVar6 != 0) {
        uVar12 = uVar7;
      }
      uVar2 = uVar15 >> (uVar9 & 0x1f) | (uVar11 << 1) << uVar14;
      uVar7 = uVar2 + (uVar10 == 0 && uVar13 == 0);
      uVar2 = (uVar11 >> (uVar9 & 0x1f) ^ 0x20000) + (uint)(uVar7 < uVar2);
      uVar8 = uVar13 >> 1 | uVar7 * -0x80000000;
      uVar6 = (uVar10 >> 1 | uVar13 * -0x80000000) & ~(uint)(uVar12 == (uVar9 & 0x7f));
      uVar9 = uVar2 >> 1;
      uVar7 = uVar7 >> 1 | uVar2 * -0x80000000;
    }
    uVar2 = uVar4 * 0x10000 + uVar9 + 0x3fff0000 | in_stack_00000014 & 0x80000000;
  }
  puVar5[2] = uVar7;
  *puVar5 = uVar6;
  puVar5[3] = uVar2;
  puVar5[1] = uVar8;
  return;
}

