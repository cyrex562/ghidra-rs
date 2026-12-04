
ulonglong FUN_140023ed0(ulonglong *param_1)

{
  short sVar1;
  byte bVar2;
  ulonglong uVar3;
  byte bVar4;
  uint uVar5;
  
  sVar1 = (short)param_1[1];
  uVar5 = (int)sVar1 & 0x7fff;
  uVar3 = 0;
  if (((0x3ffe < uVar5 && -1 < sVar1) && (uVar3 = 0xffffffff, 0xffffffdf < uVar5 - 0x401f)) &&
     (bVar4 = 0x3e - (char)param_1[1], bVar2 = bVar4 & 0x3f,
     uVar3 = *param_1 >> bVar2 | 0L << 0x40 - bVar2, (bVar4 & 0x40) != 0)) {
    uVar3 = 0;
  }
  return uVar3;
}

