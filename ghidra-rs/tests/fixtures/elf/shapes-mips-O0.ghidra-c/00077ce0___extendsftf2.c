
void __extendsftf2(f32 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int *in_a0;
  uint in_a1;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_18 [4];
  
                    /* Unresolved local var: u32 a@[DW_OP_reg5(a1)]
                       Unresolved local var: u32 aRep@[DW_OP_reg5(a1)]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  local_18[0] = in_a1 & 0x7fffffff;
  if (local_18[0] - 0x800000 >> 0x18 < 0x7f) {
    uVar2 = in_a1 << 0x19;
    iVar5 = 0;
    uVar7 = 0;
    uVar3 = (local_18[0] >> 7) + 0x3f800000;
  }
  else if (local_18[0] >> 0x17 < 0xff) {
    if (local_18[0] == 0) {
      iVar5 = 0;
      uVar7 = 0;
      uVar2 = 0;
      uVar3 = 0;
    }
    else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
      local_18[3] = 0;
      local_18[2] = 0;
      local_18[1] = 0;
      uVar3 = LZCOUNT(local_18[0]) + 0x38U & 0x3f;
      uVar6 = uVar3 + 0x59;
      uVar8 = uVar6 & 0x1f ^ 0x1f;
      iVar1 = -(uVar6 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_18 + iVar1 + 8);
      uVar2 = *(uint *)((int)local_18 + iVar1 + 4);
      iVar5 = *(uint *)((int)local_18 + iVar1) << (uVar6 & 0x1f);
      uVar7 = uVar2 << (uVar6 & 0x1f) | (*(uint *)((int)local_18 + iVar1) >> 1) >> uVar8;
      uVar2 = uVar4 << (uVar6 & 0x1f) | (uVar2 >> 1) >> uVar8;
      uVar3 = (*(int *)((int)local_18 + iVar1 + 0xc) << (uVar6 & 0x1f) | (uVar4 >> 1) >> uVar8) ^
              0x10000 | (0x3f81 - uVar3) * 0x10000;
    }
  }
  else {
    uVar2 = in_a1 << 0x19;
    iVar5 = 0;
    uVar7 = 0;
    uVar3 = local_18[0] >> 7 | 0x7fff0000;
  }
  *in_a0 = iVar5;
  in_a0[1] = uVar7;
  in_a0[2] = uVar2;
  in_a0[3] = uVar3 | in_a1 & 0x80000000;
  return;
}

