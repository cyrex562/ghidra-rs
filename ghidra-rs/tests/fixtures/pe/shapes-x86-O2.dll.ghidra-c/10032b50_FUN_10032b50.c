
float10 __cdecl FUN_10032b50(ushort param_1)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar2 = param_1 & 0x7fff;
  if ((ushort)(uVar2 - 0x400) < 0x7800) {
    uVar3 = (uint)uVar2 * 0x2000 + 0x38000000;
  }
  else {
    uVar3 = (uint)uVar2;
    if (uVar3 < 0x7c00) {
      if ((param_1 & 0x7fff) == 0) {
        uVar3 = 0;
      }
      else {
        uVar1 = 0xf;
        if ((param_1 & 0x7fff) != 0) {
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
  }
  return (float10)(float)((param_1 & 0x8000) << 0x10 | uVar3);
}

