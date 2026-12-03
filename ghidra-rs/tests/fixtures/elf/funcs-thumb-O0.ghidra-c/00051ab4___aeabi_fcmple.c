
i32 __aeabi_fcmple(f32 a,f32 b)

{
  uint in_r0;
  uint in_r1;
  int *piVar1;
  uint in_r12;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: i32 aInt@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: f32 infT@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: i32 bInt@[???] */
  uVar3 = in_r0 & 0x7fffffff;
  uVar2 = uVar3;
  if (uVar3 < 0x7f800001) {
    uVar2 = in_r1 & 0x7fffffff;
    in_r12 = uVar2;
  }
  piVar1 = (int *)(DAT_00051b50 + 0x51ad8);
  if (uVar2 < 0x7f800001) {
    if (in_r12 == 0 && uVar3 == 0) {
      piVar1 = (int *)(DAT_00051b54 + 0x51b24);
    }
    else {
      if ((int)(in_r1 & in_r0) < 0) {
        if ((int)in_r1 < (int)in_r0) {
          piVar1 = (int *)(DAT_00051b5c + 0x51b38);
          goto LAB_00051ae0;
        }
      }
      else if ((int)in_r0 < (int)in_r1) {
        piVar1 = (int *)(DAT_00051b58 + 0x51b18);
        goto LAB_00051ae0;
      }
      piVar1 = (int *)(DAT_00051b64 + 0x51b4c);
      if (in_r0 != in_r1) {
        piVar1 = (int *)(DAT_00051b60 + 0x51b48);
      }
    }
  }
LAB_00051ae0:
  return piVar1[1] & (uint)(*piVar1 != 1);
}

