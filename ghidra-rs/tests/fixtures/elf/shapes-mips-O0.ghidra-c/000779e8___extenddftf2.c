
void __extenddftf2(f64 a)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  int *in_a0;
  uint uVar4;
  uint in_a2;
  uint uVar5;
  uint in_a3;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint local_18 [4];
  
                    /* Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???] */
  local_18[1] = in_a3 & 0x7fffffff;
  if (local_18[1] - 0x100000 >> 0x15 < 0x3ff) {
    iVar6 = 0;
    uVar5 = (local_18[1] >> 4) + 0x3c000000;
    uVar3 = in_a2 << 0x1c;
    uVar4 = in_a2 >> 4 | in_a3 << 0x1c;
  }
  else if (local_18[1] >> 0x14 < 0x7ff) {
    if (in_a2 == 0 && local_18[1] == 0) {
      iVar6 = 0;
      uVar3 = 0;
      uVar4 = 0;
      uVar5 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      local_18[3] = 0;
      local_18[2] = 0;
      iVar2 = LZCOUNT(in_a2) + 0x20;
      if (local_18[1] != 0) {
        iVar2 = LZCOUNT(local_18[1]);
      }
      uVar5 = iVar2 + 0x31;
      uVar7 = uVar5 & 0x1f ^ 0x1f;
      iVar1 = -(uVar5 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_18 + iVar1 + 4);
      uVar8 = *(uint *)((int)local_18 + iVar1 + 8);
      iVar6 = *(uint *)((int)local_18 + iVar1) << (uVar5 & 0x1f);
      uVar3 = uVar4 << (uVar5 & 0x1f) | (*(uint *)((int)local_18 + iVar1) >> 1) >> uVar7;
      uVar4 = uVar8 << (uVar5 & 0x1f) | (uVar4 >> 1) >> uVar7;
      uVar5 = (0x3c01 - (iVar2 + 0x75U & 0x7f)) * 0x10000 |
              (*(int *)((int)local_18 + iVar1 + 0xc) << (uVar5 & 0x1f) | (uVar8 >> 1) >> uVar7) ^
              0x10000;
    }
  }
  else {
    iVar6 = 0;
    uVar5 = local_18[1] >> 4 | 0x7fff0000;
    uVar3 = in_a2 << 0x1c;
    uVar4 = in_a2 >> 4 | in_a3 << 0x1c;
  }
  in_a0[2] = uVar4;
  *in_a0 = iVar6;
  in_a0[1] = uVar3;
  in_a0[3] = uVar5 | in_a3 & 0x80000000;
  return;
}

