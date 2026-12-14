
void __extendhftf2(u16 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  undefined2 in_register_00000012;
  int *piVar4;
  uint in_a1;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint local_18 [4];
  
  piVar4 = (int *)CONCAT22(in_register_00000012,a);
                    /* Unresolved local var: u16 a@[DW_OP_reg5(a1)]
                       Unresolved local var: u16 aRep@[DW_OP_reg5(a1)]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u16 sign@[???] */
  local_18[0] = in_a1 & 0x7fff;
  if ((local_18[0] - 0x400 & 0xffff) < 0x7800) {
    iVar5 = 0;
    uVar6 = 0;
    uVar3 = local_18[0] * 0x40 + 0x3ff00000;
    uVar2 = 0;
  }
  else if (local_18[0] < 0x7c00) {
    if (local_18[0] == 0) {
      iVar5 = 0;
      uVar6 = 0;
      uVar2 = 0;
      uVar3 = 0;
    }
    else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
      local_18[3] = 0;
      local_18[2] = 0;
      local_18[1] = 0;
      uVar3 = LZCOUNT(local_18[0] << 0x10) + 0x1bU & 0x1f;
      uVar6 = uVar3 + 0x66;
      uVar9 = uVar6 & 0x1f ^ 0x1f;
      iVar1 = -(uVar6 >> 3 & 0xc);
      uVar8 = *(uint *)((int)local_18 + iVar1 + 4);
      uVar7 = *(uint *)((int)local_18 + iVar1 + 8);
      uVar2 = uVar7 << (uVar6 & 0x1f) | (uVar8 >> 1) >> uVar9;
      uVar3 = (*(int *)((int)local_18 + iVar1 + 0xc) << (uVar6 & 0x1f) | (uVar7 >> 1) >> uVar9) ^
              0x10000 | (0x3ff1 - uVar3) * 0x10000;
      iVar5 = *(uint *)((int)local_18 + iVar1) << (uVar6 & 0x1f);
      uVar6 = uVar8 << (uVar6 & 0x1f) | (*(uint *)((int)local_18 + iVar1) >> 1) >> uVar9;
    }
  }
  else {
    iVar5 = 0;
    uVar6 = 0;
    uVar3 = in_a1 << 6 | 0x7fff0000;
    uVar2 = 0;
  }
  *piVar4 = iVar5;
  piVar4[1] = uVar6;
  piVar4[2] = uVar2;
  piVar4[3] = uVar3 | (in_a1 & 0x8000) << 0x10;
  return;
}

