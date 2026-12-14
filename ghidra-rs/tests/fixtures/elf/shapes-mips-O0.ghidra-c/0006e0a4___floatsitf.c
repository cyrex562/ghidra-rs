
void __floatsitf(i32 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint in_a1;
  uint uVar5;
  uint uVar6;
  uint local_14 [3];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_a1 == 0) {
    uVar3 = 0;
    uVar2 = 0;
  }
  else {
                    /* Unresolved local var: u7 shift_amt@[???] */
    local_14[2] = 0;
    local_14[1] = 0;
    local_14[0] = 0;
    uVar2 = LZCOUNT((in_a1 ^ (int)in_a1 >> 0x1f) - ((int)in_a1 >> 0x1f)) ^ 0x1f;
    uVar4 = 0x70 - uVar2;
    uVar5 = uVar4 & 0x1f ^ 0x1f;
    iVar1 = -(uVar4 >> 3 & 0xc);
    uVar6 = *(uint *)((int)local_14 + iVar1 + 4);
    uVar3 = uVar6 << (uVar4 & 0x1f) | (*(uint *)((int)local_14 + iVar1) >> 1) >> uVar5;
    uVar2 = uVar2 * 0x10000 +
            ((*(int *)((int)local_14 + iVar1 + 8) << (uVar4 & 0x1f) | (uVar6 >> 1) >> uVar5) ^
            0x10000) + 0x3fff0000 | in_a1 & 0x80000000;
  }
  *(uint *)(a + 8) = uVar3;
  *(uint *)(a + 0xc) = uVar2;
  *(undefined4 *)(a + 4) = 0;
  *(undefined4 *)a = 0;
  return;
}

