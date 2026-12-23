
float __cdecl __extendhfsf2(float2 param_1)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  ushort in_XMM0_Wa;
  
  uVar3 = in_XMM0_Wa & 0x7fff;
  if ((uVar3 - 0x400 & 0xffff) < 0x7800) {
    uVar3 = uVar3 * 0x2000 + 0x38000000;
  }
  else if (uVar3 < 0x7c00) {
    uVar2 = (ushort)uVar3;
    if (uVar2 == 0) {
      uVar3 = 0;
    }
    else {
      uVar1 = 0xf;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar4 = (uVar1 ^ 0xf) + 0x1b & 0x1f;
      uVar3 = uVar3 << ((char)uVar4 + 0xdU & 0x1f) ^ 0x800000 | uVar4 * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar3 = uVar3 << 0xd | 0x7f800000;
  }
  return (float)((in_XMM0_Wa & 0x8000) << 0x10 | uVar3);
}

