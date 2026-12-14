
void __floatuntixf(u128 a)

{
  short sVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  uint uVar6;
  ushort uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint local_38 [12];
  
  local_38[5] = SUB164((undefined1  [16])a >> 0x60,0);
  local_38[4] = SUB164((undefined1  [16])a >> 0x40,0);
  puVar5 = (uint *)a;
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((local_38[4] == 0 && in_stack_00000010 == 0) && (local_38[5] == 0 && in_stack_00000014 == 0))
  {
    sVar1 = 0;
    uVar4 = 0;
    uVar3 = 0;
  }
  else {
    uVar4 = LZCOUNT(in_stack_00000010) + 0x20;
    if (in_stack_00000014 != 0) {
      uVar4 = LZCOUNT(in_stack_00000014);
    }
    iVar2 = LZCOUNT(local_38[4]) + 0x20;
    if (local_38[5] != 0) {
      iVar2 = LZCOUNT(local_38[5]);
    }
    uVar6 = iVar2 + 0x40;
    if (in_stack_00000010 != 0 || in_stack_00000014 != 0) {
      uVar6 = uVar4;
    }
    if ((uVar6 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      uVar3 = uVar6 ^ 0x40;
      local_38[0] = local_38[4];
      local_38[1] = local_38[5];
      uVar9 = uVar3 & 0x1f ^ 0x1f;
      iVar2 = -(uVar3 >> 3 & 0xc);
      uVar8 = *(uint *)((int)local_38 + iVar2 + 4);
      uVar4 = *(uint *)((int)local_38 + iVar2) << (uVar3 & 0x1f);
      uVar7 = (ushort)(*(int *)((int)local_38 + iVar2 + 8) << (uVar3 & 0x1f)) |
              (ushort)((uVar8 >> 1) >> uVar9);
      uVar3 = uVar8 << (uVar3 & 0x1f) | (*(uint *)((int)local_38 + iVar2) >> 1) >> uVar9;
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      uVar8 = uVar6 ^ 0x3f;
      local_38[0xb] = 0;
      local_38[10] = 0;
      local_38[9] = 0;
      local_38[8] = 0;
      uVar3 = uVar8 >> 3 & 0xc;
      uVar12 = uVar8 & 0x1f ^ 0x1f;
      uVar9 = *(uint *)((int)local_38 + uVar3 + 0x14);
      uVar13 = *(uint *)((int)local_38 + uVar3 + 0x18);
      uVar4 = 0x40 - LZCOUNT(~local_38[5] & local_38[5] - 1);
      if (local_38[4] != 0) {
        uVar4 = 0x20 - LZCOUNT(~local_38[4] & local_38[4] - 1);
      }
      uVar10 = (*(uint *)((int)local_38 + uVar3 + 0x10) >> (uVar8 & 0x1f) | (uVar9 << 1) << uVar12)
               + 1;
      iVar2 = 0x40 - LZCOUNT(~in_stack_00000014 & in_stack_00000014 - 1);
      if (in_stack_00000010 != 0) {
        iVar2 = 0x20 - LZCOUNT(~in_stack_00000010 & in_stack_00000010 - 1);
      }
      uVar11 = (uVar9 >> (uVar8 & 0x1f) | (uVar13 << 1) << uVar12) + (uint)(uVar10 == 0);
      uVar9 = iVar2 + 0x40;
      if (local_38[4] != 0 || local_38[5] != 0) {
        uVar9 = uVar4;
      }
      uVar12 = (uVar13 >> (uVar8 & 0x1f) | (*(int *)((int)local_38 + uVar3 + 0x1c) << 1) << uVar12)
               + (uint)(uVar10 == 0 && uVar11 == 0);
      uVar3 = uVar11 >> 1 | uVar12 * -0x80000000;
      uVar4 = (uVar10 >> 1 | uVar11 * -0x80000000) & ~(uint)(uVar9 == (uVar8 & 0x7f));
      uVar7 = (ushort)((uVar12 & 0xfffe) >> 1);
    }
    uVar3 = uVar3 | 0x80000000;
    sVar1 = (short)(uVar6 ^ 0x7f) + uVar7 + 0x3fff;
  }
  *puVar5 = uVar4;
  *(short *)(puVar5 + 2) = sVar1;
  puVar5[1] = uVar3;
  return;
}

