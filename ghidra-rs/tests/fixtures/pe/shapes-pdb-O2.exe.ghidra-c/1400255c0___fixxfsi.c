
int __cdecl __fixxfsi(float10 *param_1)

{
  short sVar1;
  byte bVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  
  sVar1 = *(short *)((longlong)param_1 + 8);
  uVar3 = 0;
  if (0x3ffe < ((int)sVar1 & 0x7fffU)) {
    if (((int)sVar1 & 0x7fffU) - 0x401e < 0xffffffe1) {
      return (sVar1 < 0) + 0x7fffffff;
    }
    bVar4 = 0x3e - (char)sVar1;
    bVar2 = bVar4 & 0x3f;
    uVar5 = (uint)(*(ulonglong *)param_1 >> bVar2) | (uint)(0L << 0x40 - bVar2);
    if ((bVar4 & 0x40) != 0) {
      uVar5 = 0;
    }
    uVar3 = -uVar5;
    if (-1 < sVar1) {
      uVar3 = uVar5;
    }
  }
  return uVar3;
}

