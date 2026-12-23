
undefined1 __cdecl __extendhfxf2(float10 *param_1,float2 param_2)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  ulonglong uVar4;
  uint in_XMM1_Da;
  
  uVar3 = in_XMM1_Da & 0x7fff;
  if ((uVar3 - 0x400 & 0xffff) < 0x7800) {
    uVar2 = (short)(uVar3 >> 10) + 0x3ff0;
    uVar4 = ((ulonglong)uVar3 | 0xfffffffffffffc00) << 0x35;
  }
  else if (uVar3 < 0x7c00) {
    uVar2 = (ushort)uVar3;
    if (uVar2 == 0) {
      uVar4 = 0;
      uVar2 = 0;
    }
    else {
      uVar1 = 0xf;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar2 = (uVar1 ^ 0xf) + 0x1b & 0x1f;
      uVar4 = (ulonglong)uVar3 << ((char)uVar2 + 0x35U & 0x3f) | 0x8000000000000000;
      uVar2 = 0x3ff1 - uVar2 | (ushort)(uVar3 >> ((byte)uVar1 & 0x1f)) ^ 1;
    }
  }
  else {
    uVar4 = ((ulonglong)uVar3 | 0xfffffffffffffc00) << 0x35;
    uVar2 = 0x7fff;
  }
  *(ulonglong *)param_1 = uVar4;
  *(ushort *)((longlong)param_1 + 8) = uVar2 | (ushort)in_XMM1_Da & 0x8000;
  return (char)param_1;
}

