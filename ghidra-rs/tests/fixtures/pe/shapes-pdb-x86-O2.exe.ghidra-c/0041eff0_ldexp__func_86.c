
float __cdecl ldexp__func_86(float param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  int in_ECX;
  uint uVar3;
  uint uVar4;
  float10 in_ST0;
  float in_XMM0_Da;
  
  if ((NAN(in_XMM0_Da)) || (0x7f7fffff < (uint)ABS(in_XMM0_Da))) {
LAB_0041f03a:
    return (float)in_ST0;
  }
  uVar2 = (int)in_XMM0_Da * 2;
  uVar3 = (uint)ABS(in_XMM0_Da) >> 0x17;
  if (uVar3 == 0) {
    uVar3 = 0x1f;
    if (uVar2 != 0) {
      for (; uVar2 >> uVar3 == 0; uVar3 = uVar3 - 1) {
      }
    }
    uVar4 = 0x3f;
    if (uVar2 != 0) {
      uVar4 = uVar3;
    }
    uVar3 = (uVar4 ^ 0xffffffe0) + 9;
  }
  if (in_ECX < 0) {
    if (in_ECX <= (int)-uVar3) {
      if (in_ECX < (int)(-0x17 - uVar3)) {
        return (float)in_ST0;
      }
      iVar1 = 0;
      if (in_XMM0_Da != 0.0) {
        for (; ((uint)in_XMM0_Da >> iVar1 & 1) == 0; iVar1 = iVar1 + 1) {
        }
      }
      return (float)in_ST0;
    }
  }
  else {
    if ((int)(0xfe - uVar3) < in_ECX) goto LAB_0041f03a;
    if ((uVar3 + in_ECX == 0 || SCARRY4(uVar3,in_ECX) != (int)(uVar3 + in_ECX) < 0) ||
       ((int)uVar3 < 1)) {
      return (float)in_ST0;
    }
  }
  return (float)in_ST0;
}

