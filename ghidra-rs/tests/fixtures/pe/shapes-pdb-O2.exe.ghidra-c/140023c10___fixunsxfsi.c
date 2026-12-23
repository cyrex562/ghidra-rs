
uint __cdecl __fixunsxfsi(float10 *param_1)

{
  short sVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  
  sVar1 = *(short *)((longlong)param_1 + 8);
  uVar3 = 0;
  if (((0x3ffe < ((int)sVar1 & 0x7fffU) && -1 < sVar1) &&
      (uVar3 = 0xffffffff, 0xffffffdf < ((int)sVar1 & 0x7fffU) - 0x401f)) &&
     (bVar4 = 0x3e - (char)sVar1, bVar2 = bVar4 & 0x3f,
     uVar3 = (uint)(*(ulonglong *)param_1 >> bVar2) | (uint)(0L << 0x40 - bVar2),
     (bVar4 & 0x40) != 0)) {
    uVar3 = 0;
  }
  return uVar3;
}

