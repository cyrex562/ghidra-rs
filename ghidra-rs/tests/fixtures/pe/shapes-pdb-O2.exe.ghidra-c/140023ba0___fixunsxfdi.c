
ulong64 __cdecl __fixunsxfdi(float10 *param_1)

{
  ushort uVar1;
  byte bVar2;
  ulong64 uVar3;
  byte bVar4;
  ushort uVar5;
  
  uVar1 = *(ushort *)((longlong)param_1 + 8);
  uVar5 = uVar1 & 0x7fff;
  if (uVar5 < 0x3fff || (short)uVar1 < 0) {
    return 0;
  }
  uVar3 = 0xffffffffffffffff;
  if (uVar5 < 0x403f) {
    bVar4 = 0x3e - (char)uVar1;
    bVar2 = bVar4 & 0x3f;
    uVar3 = *(ulonglong *)param_1 >> bVar2 | 0L << 0x40 - bVar2;
    if ((bVar4 & 0x40) != 0) {
      uVar3 = 0;
    }
    if (uVar5 == 0x403e) {
      uVar3 = *(ulonglong *)param_1;
    }
  }
  return uVar3;
}

