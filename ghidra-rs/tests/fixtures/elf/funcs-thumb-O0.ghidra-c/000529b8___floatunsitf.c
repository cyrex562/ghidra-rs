
void __floatunsitf(u32 a)

{
  int in_r1;
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint local_24 [3];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_r1 == 0) {
    uVar1 = 0;
    iVar3 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_24[2] = 0;
    local_24[1] = 0;
    local_24[0] = 0;
    uVar4 = 0x70 - (LZCOUNT(in_r1) ^ 0x1fU);
    iVar3 = -(uVar4 >> 3 & 0xc);
    uVar2 = *(uint *)((int)local_24 + iVar3 + 4);
    uVar4 = uVar4 & 0x1f;
    uVar1 = uVar2 << uVar4 | (*(uint *)((int)local_24 + iVar3) >> 1) >> (uVar4 ^ 0x1f);
    iVar3 = ((*(int *)((int)local_24 + iVar3 + 8) << uVar4 | (uVar2 >> 1) >> (uVar4 ^ 0x1f)) ^
            0x10000) + (LZCOUNT(in_r1) ^ 0x1fU) * 0x10000 + 0x3fff0000;
  }
  *(undefined4 *)a = 0;
  *(undefined4 *)(a + 4) = 0;
  *(uint *)(a + 8) = uVar1;
  *(int *)(a + 0xc) = iVar3;
  return;
}

