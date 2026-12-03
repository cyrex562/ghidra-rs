
void __floatditf(i64 a)

{
  int iVar1;
  int *piVar2;
  uint uVar3;
  uint in_r2;
  uint in_r3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_28 [4];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
  piVar2 = (int *)a;
  if (in_r2 == 0 && in_r3 == 0) {
    *piVar2 = 0;
    piVar2[1] = 0;
    piVar2[2] = 0;
    piVar2[3] = 0;
    return;
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  local_28[3] = 0;
  local_28[2] = 0;
  uVar3 = (int)in_r3 >> 0x1f;
  local_28[0] = (in_r2 ^ uVar3) - uVar3;
  local_28[1] = (in_r3 ^ uVar3) - (uVar3 + ((in_r2 ^ uVar3) < uVar3));
  uVar3 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    uVar3 = LZCOUNT(local_28[1]);
  }
  uVar6 = 0x70 - (uVar3 ^ 0x3f);
  uVar5 = uVar6 & 0x1f;
  uVar7 = uVar5 ^ 0x1f;
  iVar1 = -(uVar6 >> 3 & 0xc);
  uVar8 = *(uint *)((int)local_28 + iVar1);
  uVar6 = *(uint *)((int)local_28 + iVar1 + 4);
  uVar4 = *(uint *)((int)local_28 + iVar1 + 8);
  uVar3 = ((*(int *)((int)local_28 + iVar1 + 0xc) << uVar5 | (uVar4 >> 1) >> uVar7) ^ 0x10000) +
          (uVar3 ^ 0x3f) * 0x10000 + 0x3fff0000;
  if ((int)in_r3 < 0) {
    uVar3 = uVar3 | 0x80000000;
  }
  *piVar2 = uVar8 << uVar5;
  piVar2[1] = uVar6 << uVar5 | (uVar8 >> 1) >> uVar7;
  piVar2[2] = uVar4 << uVar5 | (uVar6 >> 1) >> uVar7;
  piVar2[3] = uVar3;
  return;
}

