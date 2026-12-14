
void __floatunditf(u64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int *piVar4;
  int iVar5;
  int in_a2;
  int iVar6;
  int in_a3;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint local_18 [4];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 exp@[???] */
  piVar4 = (int *)a;
  if (in_a2 == 0 && in_a3 == 0) {
    uVar3 = 0;
    iVar5 = 0;
    iVar6 = 0;
    uVar9 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_18[3] = 0;
    local_18[2] = 0;
    uVar1 = LZCOUNT(in_a2) + 0x20;
    if (in_a3 != 0) {
      uVar1 = LZCOUNT(in_a3);
    }
    uVar8 = 0x70 - (uVar1 ^ 0x3f);
    uVar7 = uVar8 & 0x1f ^ 0x1f;
    iVar5 = -(uVar8 >> 3 & 0xc);
    uVar9 = *(uint *)((int)local_18 + iVar5 + 4);
    uVar2 = *(uint *)((int)local_18 + iVar5 + 8);
    uVar3 = uVar2 << (uVar8 & 0x1f) | (uVar9 >> 1) >> uVar7;
    uVar9 = uVar9 << (uVar8 & 0x1f) | (*(uint *)((int)local_18 + iVar5) >> 1) >> uVar7;
    iVar6 = *(uint *)((int)local_18 + iVar5) << (uVar8 & 0x1f);
    iVar5 = (uVar1 ^ 0x3f) * 0x10000 +
            ((*(int *)((int)local_18 + iVar5 + 0xc) << (uVar8 & 0x1f) | (uVar2 >> 1) >> uVar7) ^
            0x10000) + 0x3fff0000;
  }
  piVar4[2] = uVar3;
  *piVar4 = iVar6;
  piVar4[3] = iVar5;
  piVar4[1] = uVar9;
  return;
}

