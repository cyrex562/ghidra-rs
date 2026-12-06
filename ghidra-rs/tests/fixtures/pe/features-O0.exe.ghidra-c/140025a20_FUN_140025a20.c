
ulonglong FUN_140025a20(undefined8 param_1)

{
  ulonglong uVar1;
  byte bVar2;
  ushort uVar3;
  ushort uVar4;
  
  uVar4 = (ushort)param_1;
  uVar3 = uVar4 >> 10 & 0x1f;
  if (uVar3 < 0xf || (short)uVar4 < 0) {
    return 0;
  }
  uVar1 = 0xffffffffffffffff;
  if (uVar3 != 0x1f) {
    uVar4 = uVar4 & 0x3ff | 0x400;
    bVar2 = (byte)((ulonglong)param_1 >> 8) >> 2;
    if (uVar3 < 0x19) {
      return (ulonglong)(uVar4 >> (9 - bVar2 & 0xf));
    }
    uVar1 = (ulonglong)uVar4 << (bVar2 + 0x27 & 0x3f);
  }
  return uVar1;
}

