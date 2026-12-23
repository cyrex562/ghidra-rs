
float __cdecl exp_f32(float param_1)

{
  float fVar1;
  int iVar2;
  float10 in_ST0;
  float in_XMM0_Da;
  int in_stack_00000008;
  
  if (NAN(in_XMM0_Da)) goto LAB_0041e2da;
  fVar1 = ABS(in_XMM0_Da);
  iVar2 = (int)in_XMM0_Da >> 0x1f;
  if ((uint)fVar1 < 0x42aeac50) {
    if ((uint)fVar1 < 0x3eb17219) {
      if ((uint)fVar1 < 0x39000001) goto LAB_0041e2da;
      iVar2 = 0;
    }
    else {
      if (0x3f851592 < (uint)fVar1) goto LAB_0041e227;
      iVar2 = (-iVar2 ^ 1U) + iVar2;
    }
  }
  else {
    if (((0x7f800000 < (uint)fVar1) || (-1 < (int)in_XMM0_Da && 0x42b17217 < (uint)fVar1)) ||
       (((int)in_XMM0_Da < 0 && (0x42cff1b4 < (uint)fVar1)))) goto LAB_0041e2da;
LAB_0041e227:
    iVar2 = (int)(in_XMM0_Da * 1.442695 + *(float *)(&DAT_0043f410 + iVar2 * -4));
  }
  if (iVar2 != 0) {
    fVar1 = ldexp__func_86(param_1,in_stack_00000008);
    return fVar1;
  }
LAB_0041e2da:
  return (float)in_ST0;
}

