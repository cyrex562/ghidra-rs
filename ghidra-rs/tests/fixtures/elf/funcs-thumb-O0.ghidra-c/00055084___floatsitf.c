
void __floatsitf(i32 a)

{
  int iVar1;
  int in_r1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  uint local_24 [3];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_r1 == 0) {
    uVar4 = 0;
    uVar2 = 0;
  }
  else {
    bVar5 = in_r1 < 0;
    if (bVar5) {
      in_r1 = -in_r1;
    }
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_24[2] = 0;
    local_24[1] = 0;
    local_24[0] = 0;
    uVar4 = 0x70 - (LZCOUNT(in_r1) ^ 0x1fU);
    iVar1 = -(uVar4 >> 3 & 0xc);
    uVar3 = *(uint *)((int)local_24 + iVar1 + 4);
    uVar4 = uVar4 & 0x1f;
    uVar2 = ((*(int *)((int)local_24 + iVar1 + 8) << uVar4 | (uVar3 >> 1) >> (uVar4 ^ 0x1f)) ^
            0x10000) + (LZCOUNT(in_r1) ^ 0x1fU) * 0x10000 + 0x3fff0000;
    if (bVar5) {
      uVar2 = uVar2 | 0x80000000;
    }
    uVar4 = uVar3 << uVar4 | (*(uint *)((int)local_24 + iVar1) >> 1) >> (uVar4 ^ 0x1f);
  }
  *(undefined4 *)a = 0;
  *(undefined4 *)(a + 4) = 0;
  *(uint *)(a + 8) = uVar4;
  *(uint *)(a + 0xc) = uVar2;
  return;
}

