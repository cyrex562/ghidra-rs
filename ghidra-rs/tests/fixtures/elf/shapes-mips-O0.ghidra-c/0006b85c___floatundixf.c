
void __floatundixf(u64 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  short sVar4;
  int *piVar5;
  uint uVar6;
  int iVar7;
  int in_a2;
  int in_a3;
  uint uVar8;
  uint local_18 [4];
  
                    /* Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 exp@[???] */
  piVar5 = (int *)a;
  if (in_a2 == 0 && in_a3 == 0) {
    sVar4 = 0;
    iVar7 = 0;
    uVar3 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_18[3] = 0;
    local_18[2] = 0;
    uVar2 = LZCOUNT(in_a2) + 0x20;
    if (in_a3 != 0) {
      uVar2 = LZCOUNT(in_a3);
    }
    uVar8 = uVar2 & 0x1f ^ 0x1f;
    iVar1 = -(uVar2 >> 3 & 0xc);
    uVar6 = *(uint *)((int)local_18 + iVar1 + 4);
    uVar3 = uVar6 << (uVar2 & 0x1f) | (*(uint *)((int)local_18 + iVar1) >> 1) >> uVar8 | 0x80000000;
    iVar7 = *(uint *)((int)local_18 + iVar1) << (uVar2 & 0x1f);
    sVar4 = ((ushort)(*(int *)((int)local_18 + iVar1 + 8) << (uVar2 & 0x1f)) |
            (ushort)((uVar6 >> 1) >> uVar8)) + 0x3fff + ((ushort)uVar2 ^ 0x3f);
  }
  *piVar5 = iVar7;
  *(short *)(piVar5 + 2) = sVar4;
  piVar5[1] = uVar3;
  return;
}

