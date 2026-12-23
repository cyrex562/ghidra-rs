
float16 * __cdecl __extendhftf2(float16 *__return_storage_ptr__,float2 param_1)

{
  byte bVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  ulonglong uVar5;
  ushort uVar6;
  ushort in_XMM0_Wa;
  
  uVar4 = in_XMM0_Wa & 0x7fff;
  if ((uVar4 - 0x400 & 0xffff) < 0x7800) {
    uVar5 = ((ulonglong)uVar4 << 0x26) + 0x3ff0000000000000;
  }
  else if (uVar4 < 0x7c00) {
    uVar3 = (ushort)uVar4;
    if (uVar3 == 0) {
      uVar5 = 0;
    }
    else {
      uVar6 = 0xf;
      if (uVar3 != 0) {
        for (; uVar3 >> uVar6 == 0; uVar6 = uVar6 - 1) {
        }
      }
      uVar6 = (uVar6 ^ 0xf) + 0x1b & 0x1f;
      uVar3 = uVar6 + 0x66;
      bVar2 = (byte)uVar3;
      bVar1 = bVar2 & 0x3f;
      uVar5 = 0L << bVar1 | (ulonglong)(uVar4 >> 0x40 - bVar1);
      if ((uVar3 & 0x40) != 0) {
        uVar5 = (ulonglong)uVar4 << (bVar2 & 0x3f);
      }
      uVar5 = (ulonglong)(ushort)(0x3ff1 - uVar6) << 0x30 | uVar5 ^ 0x1000000000000;
    }
  }
  else {
    uVar5 = ((ulonglong)uVar4 | 0x1fffc00) << 0x26;
  }
  return (float16 *)((ulonglong)(in_XMM0_Wa & 0x8000) << 0x30 | uVar5);
}

