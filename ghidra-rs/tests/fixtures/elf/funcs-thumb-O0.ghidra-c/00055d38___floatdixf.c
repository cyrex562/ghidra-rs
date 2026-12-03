
void __floatdixf(i64 a)

{
  int iVar1;
  int *piVar2;
  ushort uVar3;
  uint uVar4;
  uint in_r2;
  uint in_r3;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_28 [4];
  
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???] */
  piVar2 = (int *)a;
  if (in_r2 == 0 && in_r3 == 0) {
    *(undefined2 *)(piVar2 + 2) = 0;
    *piVar2 = 0;
    piVar2[1] = 0;
    return;
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  local_28[3] = 0;
  local_28[2] = 0;
  uVar4 = (int)in_r3 >> 0x1f;
  local_28[0] = (in_r2 ^ uVar4) - uVar4;
  local_28[1] = (in_r3 ^ uVar4) - (uVar4 + ((in_r2 ^ uVar4) < uVar4));
  uVar4 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    uVar4 = LZCOUNT(local_28[1]);
  }
  uVar6 = uVar4 & 0x1f;
  iVar1 = -(uVar4 >> 3 & 0xc);
  uVar7 = *(uint *)((int)local_28 + iVar1);
  uVar5 = *(uint *)((int)local_28 + iVar1 + 4);
  uVar3 = ((ushort)(*(int *)((int)local_28 + iVar1 + 8) << uVar6) |
          (ushort)((uVar5 >> 1) >> (uVar6 ^ 0x1f))) + ((ushort)uVar4 ^ 0x3f) + 0x3fff;
  if ((int)in_r3 < 0) {
    uVar3 = uVar3 | 0x8000;
  }
  *(ushort *)(piVar2 + 2) = uVar3;
  *piVar2 = uVar7 << uVar6;
  piVar2[1] = uVar5 << uVar6 | (uVar7 >> 1) >> (uVar6 ^ 0x1f) | 0x80000000;
  return;
}

