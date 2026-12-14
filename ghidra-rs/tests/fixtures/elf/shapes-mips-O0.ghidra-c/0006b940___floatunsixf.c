
void __floatunsixf(u32 a)

{
  uint uVar1;
  uint uVar2;
  short sVar3;
  uint in_a1;
  
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_a1 == 0) {
    sVar3 = 0;
    uVar2 = 0;
  }
  else {
    uVar1 = LZCOUNT(in_a1);
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar2 = in_a1 << (uVar1 & 0x1f) | 0x80000000;
    sVar3 = ((ushort)uVar1 ^ 0x1f) + (short)((in_a1 >> 1) >> (~uVar1 & 0x1f)) + 0x3fff;
  }
  *(short *)(a + 8) = sVar3;
  *(uint *)(a + 4) = uVar2;
  *(undefined4 *)a = 0;
  return;
}

