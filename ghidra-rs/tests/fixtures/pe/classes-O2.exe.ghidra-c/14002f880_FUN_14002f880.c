
uint FUN_14002f880(undefined8 param_1)

{
  uint uVar1;
  byte bVar2;
  ushort uVar3;
  ushort uVar4;
  
  uVar4 = (ushort)param_1;
  uVar3 = uVar4 >> 10 & 0x1f;
  uVar1 = 0;
  if ((0xe < uVar3 && -1 < (short)uVar4) && (uVar1 = 0xffffffff, uVar3 != 0x1f)) {
    uVar4 = uVar4 & 0x3ff | 0x400;
    bVar2 = (byte)((ulonglong)param_1 >> 8) >> 2;
    if (uVar3 < 0x19) {
      return (uint)(uVar4 >> (9 - bVar2 & 0xf));
    }
    uVar1 = (uint)uVar4 << (bVar2 + 7 & 0x1f);
  }
  return uVar1;
}

