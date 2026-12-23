
float __cdecl sin_f32(float param_1)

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
    goto LAB_00411124;
  }
  if (uVar1 < 0x407b53d2) {
    if (uVar1 < 0x4016cbe4) {
      if ((int)in_XMM0_Da < 0) goto switchD_00411145_caseD_3;
      goto switchD_00411145_caseD_1;
    }
switchD_00411145_caseD_2:
  }
  else {
    if (uVar1 < 0x40e231d6) {
      if (uVar1 < 0x40afede0) {
        if (-1 < (int)in_XMM0_Da) goto switchD_00411145_caseD_3;
switchD_00411145_caseD_1:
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
      case 1:
        goto switchD_00411145_caseD_1;
      case 2:
        goto switchD_00411145_caseD_2;
      case 3:
switchD_00411145_caseD_3:
        return (float)in_ST0;
      }
    }
  }
LAB_00411124:
  return (float)in_ST0;
}

