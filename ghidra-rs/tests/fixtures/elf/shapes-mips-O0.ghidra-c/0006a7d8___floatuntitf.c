
void __floatuntitf(u128 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint local_40 [12];
  
  local_40[5] = SUB164((undefined1  [16])a >> 0x60,0);
  local_40[4] = SUB164((undefined1  [16])a >> 0x40,0);
  puVar5 = (uint *)a;
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((local_40[4] == 0 && in_stack_00000010 == 0) && (local_40[5] == 0 && in_stack_00000014 == 0))
  {
    uVar6 = 0;
    uVar3 = 0;
    uVar1 = 0;
    uVar7 = 0;
  }
  else {
    uVar3 = LZCOUNT(in_stack_00000010) + 0x20;
    if (in_stack_00000014 != 0) {
      uVar3 = LZCOUNT(in_stack_00000014);
    }
    iVar2 = LZCOUNT(local_40[4]) + 0x20;
    if (local_40[5] != 0) {
      iVar2 = LZCOUNT(local_40[5]);
    }
    uVar6 = iVar2 + 0x40;
    if (in_stack_00000010 != 0 || in_stack_00000014 != 0) {
      uVar6 = uVar3;
    }
    uVar3 = uVar6 ^ 0x7f;
    if (uVar3 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
      local_40[0] = local_40[4];
      local_40[1] = local_40[5];
      uVar1 = 0x70 - uVar3;
      uVar8 = uVar1 & 0x1f ^ 0x1f;
      iVar2 = -(uVar1 >> 3 & 0xc);
      uVar6 = *(uint *)((int)local_40 + iVar2 + 4);
      uVar4 = *(uint *)((int)local_40 + iVar2 + 8);
      uVar7 = uVar6 << (uVar1 & 0x1f) | (*(uint *)((int)local_40 + iVar2) >> 1) >> uVar8;
      uVar6 = uVar4 << (uVar1 & 0x1f) | (uVar6 >> 1) >> uVar8;
      uVar4 = (*(int *)((int)local_40 + iVar2 + 0xc) << (uVar1 & 0x1f) | (uVar4 >> 1) >> uVar8) ^
              0x10000;
      uVar1 = *(uint *)((int)local_40 + iVar2) << (uVar1 & 0x1f);
    }
    else {
                    /* Unresolved local var: bool exact_tie@[???] */
      local_40[0xb] = 0;
      local_40[10] = 0;
      local_40[9] = 0;
      local_40[8] = 0;
      uVar6 = 0xe - uVar6;
      uVar7 = uVar6 >> 3 & 0xc;
      uVar4 = uVar6 & 0x1f ^ 0x1f;
      uVar1 = 0x40 - LZCOUNT(~local_40[5] & local_40[5] - 1);
      if (local_40[4] != 0) {
        uVar1 = 0x20 - LZCOUNT(~local_40[4] & local_40[4] - 1);
      }
      uVar8 = *(uint *)((int)local_40 + uVar7 + 0x14);
      uVar12 = *(uint *)((int)local_40 + uVar7 + 0x18);
      uVar11 = *(uint *)((int)local_40 + uVar7 + 0x1c);
      iVar2 = 0x40 - LZCOUNT(~in_stack_00000014 & in_stack_00000014 - 1);
      if (in_stack_00000010 != 0) {
        iVar2 = 0x20 - LZCOUNT(~in_stack_00000010 & in_stack_00000010 - 1);
      }
      uVar9 = (*(uint *)((int)local_40 + uVar7 + 0x10) >> (uVar6 & 0x1f) | (uVar8 << 1) << uVar4) +
              1;
      uVar7 = iVar2 + 0x40;
      if (local_40[4] != 0 || local_40[5] != 0) {
        uVar7 = uVar1;
      }
      uVar10 = (uVar8 >> (uVar6 & 0x1f) | (uVar12 << 1) << uVar4) + (uint)(uVar9 == 0);
      uVar4 = uVar12 >> (uVar6 & 0x1f) | (uVar11 << 1) << uVar4;
      uVar8 = uVar4 + (uVar9 == 0 && uVar10 == 0);
      uVar1 = (uVar9 >> 1 | uVar10 * -0x80000000) & ~(uint)(uVar7 == (uVar6 & 0x7f));
      uVar6 = (uVar11 >> (uVar6 & 0x1f) ^ 0x20000) + (uint)(uVar8 < uVar4);
      uVar7 = uVar10 >> 1 | uVar8 * -0x80000000;
      uVar4 = uVar6 >> 1;
      uVar6 = uVar8 >> 1 | uVar6 * -0x80000000;
    }
    uVar3 = uVar3 * 0x10000 + uVar4 + 0x3fff0000;
  }
  puVar5[2] = uVar6;
  *puVar5 = uVar1;
  puVar5[3] = uVar3;
  puVar5[1] = uVar7;
  return;
}

