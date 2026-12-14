
void __floatditf(i64 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  int *piVar4;
  uint uVar5;
  uint in_a2;
  int iVar6;
  uint in_a3;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint local_18 [4];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
  piVar4 = (int *)a;
  if (in_a2 == 0 && in_a3 == 0) {
    uVar3 = 0;
    uVar5 = 0;
    iVar6 = 0;
    uVar9 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_18[3] = 0;
    local_18[2] = 0;
    local_18[0] = in_a2;
    if ((int)in_a3 < 0) {
      local_18[0] = -in_a2;
    }
    local_18[1] = in_a3;
    if ((int)in_a3 < 0) {
      local_18[1] = -(in_a3 + (in_a2 != 0));
    }
    uVar5 = LZCOUNT(local_18[0]) + 0x20;
    if (local_18[1] != 0) {
      uVar5 = LZCOUNT(local_18[1]);
    }
    uVar7 = 0x70 - (uVar5 ^ 0x3f);
    uVar8 = uVar7 & 0x1f ^ 0x1f;
    iVar1 = -(uVar7 >> 3 & 0xc);
    uVar2 = *(uint *)((int)local_18 + iVar1 + 8);
    uVar9 = *(uint *)((int)local_18 + iVar1 + 4);
    uVar3 = uVar2 << (uVar7 & 0x1f) | (uVar9 >> 1) >> uVar8;
    iVar6 = *(uint *)((int)local_18 + iVar1) << (uVar7 & 0x1f);
    uVar9 = uVar9 << (uVar7 & 0x1f) | (*(uint *)((int)local_18 + iVar1) >> 1) >> uVar8;
    uVar5 = (uVar5 ^ 0x3f) * 0x10000 +
            ((*(int *)((int)local_18 + iVar1 + 0xc) << (uVar7 & 0x1f) | (uVar2 >> 1) >> uVar8) ^
            0x10000) + 0x3fff0000 | in_a3 & 0x80000000;
  }
  piVar4[2] = uVar3;
  *piVar4 = iVar6;
  piVar4[3] = uVar5;
  piVar4[1] = uVar9;
  return;
}

