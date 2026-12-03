
void __floatsixf(i32 a)

{
  ushort uVar1;
  uint in_r1;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: u80 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
  if (in_r1 == 0) {
    *(undefined4 *)a = 0;
    *(undefined2 *)(a + 8) = 0;
    *(undefined4 *)(a + 4) = 0;
    return;
  }
  uVar3 = in_r1;
  if ((int)in_r1 < 0) {
    uVar3 = -in_r1;
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  uVar2 = LZCOUNT(uVar3);
  uVar1 = ((ushort)uVar2 ^ 0x1f) +
          ((ushort)((uVar3 >> 1) >> ((uVar2 | 0x20) ^ 0x3f)) | (ushort)(0 << (uVar2 & 0x1f))) +
          0x3fff;
  if ((int)in_r1 < 0) {
    uVar1 = uVar1 | 0x8000;
  }
  *(undefined4 *)a = 0;
  *(ushort *)(a + 8) = uVar1;
  *(uint *)(a + 4) = uVar3 << (uVar2 & 0x1f) | 0x80000000;
  return;
}

