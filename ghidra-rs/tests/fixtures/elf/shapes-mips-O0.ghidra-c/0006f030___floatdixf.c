
void __floatdixf(i64 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  int *piVar5;
  int iVar6;
  uint in_a2;
  uint uVar7;
  int in_a3;
  uint uVar8;
  uint local_18 [4];
  
                    /* Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 exp@[???] */
  piVar5 = (int *)a;
  if (in_a2 == 0 && in_a3 == 0) {
    uVar4 = 0;
    iVar6 = 0;
    uVar3 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_18[3] = 0;
    local_18[2] = 0;
    local_18[0] = in_a2;
    if (in_a3 < 0) {
      local_18[0] = -in_a2;
    }
    local_18[1] = in_a3;
    if (in_a3 < 0) {
      local_18[1] = -(in_a3 + (uint)(in_a2 != 0));
    }
    uVar2 = LZCOUNT(local_18[0]) + 0x20;
    if (local_18[1] != 0) {
      uVar2 = LZCOUNT(local_18[1]);
    }
    uVar8 = uVar2 & 0x1f ^ 0x1f;
    iVar1 = -(uVar2 >> 3 & 0xc);
    uVar7 = *(uint *)((int)local_18 + iVar1 + 4);
    uVar3 = uVar7 << (uVar2 & 0x1f) | (*(uint *)((int)local_18 + iVar1) >> 1) >> uVar8 | 0x80000000;
    iVar6 = *(uint *)((int)local_18 + iVar1) << (uVar2 & 0x1f);
    uVar4 = ((ushort)(*(int *)((int)local_18 + iVar1 + 8) << (uVar2 & 0x1f)) |
            (ushort)((uVar7 >> 1) >> uVar8)) + ((ushort)uVar2 ^ 0x3f) + 0x3fff |
            (ushort)((uint)in_a3 >> 0x10) & 0x8000;
  }
  *piVar5 = iVar6;
  *(ushort *)(piVar5 + 2) = uVar4;
  piVar5[1] = uVar3;
  return;
}

