
float __cdecl div_f32(float param_1,float param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  float10 in_ST0;
  uint in_XMM0_Da;
  uint in_XMM1_Da;
  
  if ((((((in_XMM1_Da >> 0x17 & 0xff) - 0xff < 0xffffff02 ||
          (in_XMM0_Da >> 0x17 & 0xff) - 0xff < 0xffffff02) &&
        (uVar3 = in_XMM0_Da & 0x7fffffff, uVar3 < 0x7f800001)) &&
       (uVar2 = in_XMM1_Da & 0x7fffffff, uVar2 < 0x7f800001)) &&
      ((uVar3 != 0x7f800000 && (uVar2 != 0x7f800000)))) && ((uVar3 != 0 && (uVar2 != 0)))) {
    if ((uVar3 < 0x800000) && (iVar1 = 0x1f, (in_XMM0_Da & 0x7fffff) != 0)) {
      for (; (in_XMM0_Da & 0x7fffff) >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    if ((uVar2 < 0x800000) && (iVar1 = 0x1f, (in_XMM1_Da & 0x7fffff) != 0)) {
      for (; (in_XMM1_Da & 0x7fffff) >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
  }
  return (float)in_ST0;
}

