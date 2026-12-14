
void __floatsixf(i32 a)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  uint in_a1;
  
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_a1 == 0) {
    uVar3 = 0;
    uVar2 = 0;
  }
  else {
    uVar1 = (in_a1 ^ (int)in_a1 >> 0x1f) - ((int)in_a1 >> 0x1f);
    uVar4 = LZCOUNT(uVar1);
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar2 = uVar1 << (uVar4 & 0x1f) | 0x80000000;
    uVar3 = ((ushort)uVar4 ^ 0x1f) + (short)((uVar1 >> 1) >> (~uVar4 & 0x1f)) + 0x3fff |
            (ushort)((int)in_a1 >> 0x1f) & 0x8000;
  }
  *(ushort *)(a + 8) = uVar3;
  *(uint *)(a + 4) = uVar2;
  *(undefined4 *)a = 0;
  return;
}

