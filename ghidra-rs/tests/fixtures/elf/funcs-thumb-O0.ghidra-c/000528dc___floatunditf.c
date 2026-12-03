
void __floatunditf(u64 a)

{
  int *piVar1;
  uint uVar2;
  int in_r2;
  int in_r3;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint auStack_30 [4];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 exp@[???] */
  piVar1 = (int *)a;
  if (in_r2 == 0 && in_r3 == 0) {
    *piVar1 = 0;
    piVar1[1] = 0;
    piVar1[2] = 0;
    piVar1[3] = 0;
    return;
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  auStack_30[3] = 0;
  auStack_30[2] = 0;
  uVar2 = LZCOUNT(in_r2) + 0x20;
  if (in_r3 != 0) {
    uVar2 = LZCOUNT(in_r3);
  }
  uVar8 = 0x70 - (uVar2 ^ 0x3f);
  uVar5 = uVar8 & 0x1f;
  uVar6 = uVar5 ^ 0x1f;
  iVar7 = -(uVar8 >> 3 & 0xc);
  uVar3 = *(uint *)((int)auStack_30 + iVar7);
  uVar8 = *(uint *)((int)auStack_30 + iVar7 + 4);
  uVar4 = *(uint *)((int)auStack_30 + iVar7 + 8);
  iVar7 = *(int *)((int)auStack_30 + iVar7 + 0xc);
  *piVar1 = uVar3 << uVar5;
  piVar1[1] = uVar8 << uVar5 | (uVar3 >> 1) >> uVar6;
  piVar1[2] = uVar4 << uVar5 | (uVar8 >> 1) >> uVar6;
  piVar1[3] = ((iVar7 << uVar5 | (uVar4 >> 1) >> uVar6) ^ 0x10000) + (uVar2 ^ 0x3f) * 0x10000 +
              0x3fff0000;
  return;
}

