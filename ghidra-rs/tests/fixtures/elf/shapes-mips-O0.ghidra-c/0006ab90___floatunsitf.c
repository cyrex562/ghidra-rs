
void __floatunsitf(u32 a)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  int in_a1;
  uint uVar4;
  uint uVar5;
  uint local_14 [3];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_a1 == 0) {
    uVar1 = 0;
    iVar3 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_14[2] = 0;
    local_14[1] = 0;
    local_14[0] = 0;
    uVar2 = 0x70 - (LZCOUNT(in_a1) ^ 0x1fU);
    uVar5 = uVar2 & 0x1f ^ 0x1f;
    iVar3 = -(uVar2 >> 3 & 0xc);
    uVar4 = *(uint *)((int)local_14 + iVar3 + 4);
    uVar1 = uVar4 << (uVar2 & 0x1f) | (*(uint *)((int)local_14 + iVar3) >> 1) >> uVar5;
    iVar3 = (LZCOUNT(in_a1) ^ 0x1fU) * 0x10000 +
            ((*(int *)((int)local_14 + iVar3 + 8) << (uVar2 & 0x1f) | (uVar4 >> 1) >> uVar5) ^
            0x10000) + 0x3fff0000;
  }
  *(uint *)(a + 8) = uVar1;
  *(int *)(a + 0xc) = iVar3;
  *(undefined4 *)(a + 4) = 0;
  *(undefined4 *)a = 0;
  return;
}

