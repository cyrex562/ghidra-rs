
ulonglong FUN_140024af0(ulonglong *param_1)

{
  short sVar1;
  byte bVar2;
  ulonglong uVar3;
  byte bVar4;
  ulonglong uVar5;
  
  sVar1 = (short)param_1[1];
  uVar3 = 0;
  if (0x3ffe < ((int)sVar1 & 0x7fffU)) {
    if (((int)sVar1 & 0x7fffU) - 0x401e < 0xffffffe1) {
      return (ulonglong)((sVar1 < 0) + 0x7fffffff);
    }
    bVar4 = 0x3e - (char)param_1[1];
    bVar2 = bVar4 & 0x3f;
    uVar5 = *param_1 >> bVar2 | 0L << 0x40 - bVar2;
    if ((bVar4 & 0x40) != 0) {
      uVar5 = 0;
    }
    uVar3 = (ulonglong)(uint)-(int)uVar5;
    if (-1 < sVar1) {
      uVar3 = uVar5 & 0xffffffff;
    }
  }
  return uVar3;
}

