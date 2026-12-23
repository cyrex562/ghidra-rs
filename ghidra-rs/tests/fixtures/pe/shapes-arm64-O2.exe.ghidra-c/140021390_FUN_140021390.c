
ulonglong FUN_140021390(ulonglong param_1,ushort param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  if ((param_2 & 0x7fff) < 0x3fff) {
    return 0;
  }
  uVar3 = (uint)(short)param_2;
  if (0x403d < (param_2 & 0x7fff)) {
    return (longlong)((ulonglong)uVar3 << 0x20) >> 0x2f ^ 0x7fffffffffffffff;
  }
  uVar2 = 0;
  if ((0x3e - uVar3 & 0x40) == 0) {
    uVar2 = param_1 >> ((ulonglong)(0x3e - uVar3 & 0x7f) & 0x3f);
  }
  uVar1 = -uVar2;
  if (-1 < (int)uVar3) {
    uVar1 = uVar2;
  }
  return uVar1;
}

