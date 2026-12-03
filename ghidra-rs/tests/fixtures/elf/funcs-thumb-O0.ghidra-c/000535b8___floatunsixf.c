
void __floatunsixf(u32 a)

{
  uint in_r1;
  uint uVar1;
  
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_r1 == 0) {
    *(undefined2 *)(a + 8) = 0;
    *(undefined4 *)a = 0;
    *(undefined4 *)(a + 4) = 0;
    return;
  }
  uVar1 = LZCOUNT(in_r1);
                    /* Unresolved local var: u7 shift_amt@[???] */
  *(ushort *)(a + 8) =
       ((ushort)uVar1 ^ 0x1f) +
       ((ushort)((in_r1 >> 1) >> ((uVar1 | 0x20) ^ 0x3f)) | (ushort)(0 << (uVar1 & 0x1f))) + 0x3fff;
  *(undefined4 *)a = 0;
  *(uint *)(a + 4) = in_r1 << (uVar1 & 0x1f) | 0x80000000;
  return;
}

