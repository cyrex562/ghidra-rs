
void __floatundixf(u64 a)

{
  int iVar1;
  int *piVar2;
  short sVar3;
  uint uVar4;
  int in_r2;
  int in_r3;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint auStack_28 [4];
  
  piVar2 = (int *)a;
                    /* Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r2 == 0 && in_r3 == 0) {
    sVar3 = 0;
    iVar7 = 0;
    uVar4 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    auStack_28[3] = 0;
    auStack_28[2] = 0;
    uVar4 = LZCOUNT(in_r2) + 0x20;
    if (in_r3 != 0) {
      uVar4 = LZCOUNT(in_r3);
    }
    iVar1 = -(uVar4 >> 3 & 0xc);
    uVar6 = *(uint *)((int)auStack_28 + iVar1 + 4);
    uVar5 = uVar4 & 0x1f;
    iVar7 = *(uint *)((int)auStack_28 + iVar1) << uVar5;
    sVar3 = ((ushort)uVar4 ^ 0x3f) +
            ((ushort)(*(int *)((int)auStack_28 + iVar1 + 8) << uVar5) |
            (ushort)((uVar6 >> 1) >> (uVar5 ^ 0x1f))) + 0x3fff;
    uVar4 = uVar6 << uVar5 | (*(uint *)((int)auStack_28 + iVar1) >> 1) >> (uVar5 ^ 0x1f) |
            0x80000000;
  }
  *piVar2 = iVar7;
  *(short *)(piVar2 + 2) = sVar3;
  piVar2[1] = uVar4;
  return;
}

