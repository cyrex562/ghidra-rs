
i32 __aeabi_fcmplt(f32 a,f32 b)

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
  piVar1 = (int *)(DAT_00051c08 + 0x51b8c);
  if (uVar2 < 0x7f800001) {
    if (in_r12 == 0 && uVar3 == 0) {
      piVar1 = (int *)(DAT_00051c0c + 0x51bdc);
    }
    else {
      if ((int)(in_r1 & in_r0) < 0) {
        if ((int)in_r1 < (int)in_r0) {
          piVar1 = (int *)(DAT_00051c14 + 0x51bf0);
          goto LAB_00051b94;
        }
      }
      else if ((int)in_r0 < (int)in_r1) {
        piVar1 = (int *)(DAT_00051c10 + 0x51bd0);
        goto LAB_00051b94;
      }
      piVar1 = (int *)(DAT_00051c1c + 0x51c04);
      if (in_r0 != in_r1) {
        piVar1 = (int *)(DAT_00051c18 + 0x51c00);
      }
    }
  }
LAB_00051b94:
  return piVar1[1] & (uint)(*piVar1 == -1);
}

