
void __floattixf(i128 a)

{
  int iVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint local_38 [12];
  
  uVar4 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar3 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar2 = (uint *)a;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((uVar3 == 0 && in_stack_00000010 == 0) && (uVar4 == 0 && in_stack_00000014 == 0)) {
    uVar5 = 0;
    uVar4 = 0;
    uVar3 = 0;
  }
  else {
    uVar6 = (uint)(uVar4 != 0);
    if (uVar4 == 0) {
      uVar6 = (uint)(uVar3 != 0);
    }
    local_38[4] = uVar3;
    if ((int)in_stack_00000014 < 0) {
      local_38[4] = -uVar3;
    }
    local_38[5] = uVar4;
    local_38[6] = in_stack_00000010;
    local_38[7] = in_stack_00000014;
    if ((int)in_stack_00000014 < 0) {
      local_38[5] = -(uVar4 + (uVar3 != 0));
      local_38[6] = -in_stack_00000010 - uVar6;
      local_38[7] = -(in_stack_00000014 + (in_stack_00000010 != 0) +
                     (uint)(-in_stack_00000010 < uVar6));
    }
    iVar1 = LZCOUNT(local_38[4]) + 0x20;
    if (local_38[5] != 0) {
      iVar1 = LZCOUNT(local_38[5]);
    }
    uVar6 = LZCOUNT(local_38[6]) + 0x20;
    if (local_38[7] != 0) {
      uVar6 = LZCOUNT(local_38[7]);
    }
    uVar11 = iVar1 + 0x40;
    if (local_38[6] != 0 || local_38[7] != 0) {
      uVar11 = uVar6;
    }
    if ((uVar11 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      uVar3 = uVar11 ^ 0x40;
      local_38[0] = local_38[4];
      local_38[1] = local_38[5];
      local_38[2] = local_38[6];
      uVar7 = uVar3 & 0x1f ^ 0x1f;
      iVar1 = -(uVar3 >> 3 & 0xc);
      uVar6 = *(uint *)((int)local_38 + iVar1 + 4);
      uVar4 = *(uint *)((int)local_38 + iVar1) << (uVar3 & 0x1f);
      uVar5 = (ushort)(*(int *)((int)local_38 + iVar1 + 8) << (uVar3 & 0x1f)) |
              (ushort)((uVar6 >> 1) >> uVar7);
      uVar3 = uVar6 << (uVar3 & 0x1f) | (*(uint *)((int)local_38 + iVar1) >> 1) >> uVar7;
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar7 = uVar11 ^ 0x3f;
      local_38[0xb] = 0;
      local_38[10] = 0;
      local_38[9] = 0;
      local_38[8] = 0;
      uVar12 = uVar7 >> 3 & 0xc;
      uVar13 = uVar7 & 0x1f ^ 0x1f;
      uVar14 = *(uint *)((int)local_38 + uVar12 + 0x18);
      uVar9 = *(uint *)((int)local_38 + uVar12 + 0x14);
      uVar6 = 0x40 - LZCOUNT(~uVar4 & uVar4 - 1);
      if (uVar3 != 0) {
        uVar6 = 0x20 - LZCOUNT(~uVar3 & uVar3 - 1);
      }
      uVar8 = (*(uint *)((int)local_38 + uVar12 + 0x10) >> (uVar7 & 0x1f) | (uVar9 << 1) << uVar13)
              + 1;
      iVar1 = 0x40 - LZCOUNT(~in_stack_00000014 & in_stack_00000014 - 1);
      if (in_stack_00000010 != 0) {
        iVar1 = 0x20 - LZCOUNT(~in_stack_00000010 & in_stack_00000010 - 1);
      }
      uVar10 = (uVar9 >> (uVar7 & 0x1f) | (uVar14 << 1) << uVar13) + (uint)(uVar8 == 0);
      uVar9 = iVar1 + 0x40;
      if (uVar3 != 0 || uVar4 != 0) {
        uVar9 = uVar6;
      }
      uVar6 = (uVar14 >> (uVar7 & 0x1f) | (*(int *)((int)local_38 + uVar12 + 0x1c) << 1) << uVar13)
              + (uint)(uVar8 == 0 && uVar10 == 0);
      uVar4 = (uVar8 >> 1 | uVar10 * -0x80000000) & ~(uint)(uVar9 == (uVar7 & 0x7f));
      uVar3 = uVar10 >> 1 | uVar6 * -0x80000000;
      uVar5 = (ushort)((uVar6 & 0xfffe) >> 1);
    }
    uVar3 = uVar3 | 0x80000000;
    uVar5 = (short)(uVar11 ^ 0x7f) + uVar5 + 0x3fff | (ushort)(in_stack_00000014 >> 0x10) & 0x8000;
  }
  *puVar2 = uVar4;
  *(ushort *)(puVar2 + 2) = uVar5;
  puVar2[1] = uVar3;
  return;
}

