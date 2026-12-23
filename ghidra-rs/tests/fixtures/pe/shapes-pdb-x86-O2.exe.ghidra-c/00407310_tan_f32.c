
float __cdecl tan_f32(float param_1)

{
  uint uVar1;
  float10 in_ST0;
  float10 extraout_ST0;
  uint in_XMM0_Da;
  float in_stack_ffffffe8;
  double *in_stack_ffffffec;
  
  uVar1 = in_XMM0_Da & 0x7fffffff;
  if (uVar1 < 0x3f490fdb) {
    if (uVar1 < 0x39800000) {
      if (uVar1 < 0x800000) {
        return (float)in_ST0;
      }
      return (float)in_ST0;
    }
LAB_004073ec:
    return (float)in_ST0;
  }
  if (uVar1 < 0x407b53d2) {
    if (0x4016cbe3 < uVar1) {
LAB_004074e0:
      return (float)in_ST0;
    }
  }
  else {
    if (0x40e231d5 < uVar1) {
      if (0x7f7fffff < uVar1) {
        return (float)in_ST0;
      }
      uVar1 = rem_pio2f(in_stack_ffffffe8,in_stack_ffffffec);
      in_ST0 = extraout_ST0;
      if ((uVar1 & 1) != 0) {
        return (float)extraout_ST0;
      }
      goto LAB_004073ec;
    }
    if (0x40afeddf < uVar1) goto LAB_004074e0;
  }
  return (float)in_ST0;
}

