
ulonglong FUN_140032a40(undefined8 param_1)

{
  ushort uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ushort uVar4;
  ushort uVar5;
  
  uVar1 = (ushort)param_1;
  uVar4 = uVar1 >> 10 & 0x1f;
  if (uVar4 < 0xf) {
    return 0;
  }
  if (uVar4 == 0x1f) {
    uVar2 = 0x8000000000000000;
    if (-1 < (short)uVar1) {
      uVar2 = 0x7fffffffffffffff;
    }
    return uVar2;
  }
  uVar5 = uVar1 & 0x3ff | 0x400;
  if (uVar4 < 0x19) {
    uVar2 = (ulonglong)(uVar5 >> (9 - ((byte)((ulonglong)param_1 >> 8) >> 2) & 0xf));
  }
  else {
    uVar2 = (ulonglong)uVar5 << ((char)uVar4 + 0x27U & 0x3f);
  }
  uVar3 = -uVar2;
  if (-1 < (short)uVar1) {
    uVar3 = uVar2;
  }
  return uVar3;
}

