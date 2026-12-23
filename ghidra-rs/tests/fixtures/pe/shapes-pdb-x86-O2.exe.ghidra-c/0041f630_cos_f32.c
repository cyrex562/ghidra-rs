
float __cdecl cos_f32(float param_1)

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
      return (float)in_ST0;
    }
    goto switchD_0041f81e_caseD_0;
  }
  if (uVar1 < 0x407b53d2) {
    if (0x4016cbe3 < uVar1) {
switchD_0041f81e_caseD_2:
      return (float)in_ST0;
    }
    if (-1 < (int)in_XMM0_Da) {
      return (float)in_ST0;
    }
  }
  else if (uVar1 < 0x40e231d6) {
    if (0x40afeddf < uVar1) {
switchD_0041f81e_caseD_0:
      return (float)in_ST0;
    }
  }
  else {
    if (0x7f7fffff < uVar1) {
      return (float)in_ST0;
    }
    uVar1 = rem_pio2f(in_stack_ffffffe8,in_stack_ffffffec);
    in_ST0 = extraout_ST0;
    switch(uVar1 & 3) {
    case 0:
      goto switchD_0041f81e_caseD_0;
    case 1:
      goto LAB_0041f8d1;
    case 2:
      goto switchD_0041f81e_caseD_2;
    }
  }
LAB_0041f8d1:
  return (float)in_ST0;
}

