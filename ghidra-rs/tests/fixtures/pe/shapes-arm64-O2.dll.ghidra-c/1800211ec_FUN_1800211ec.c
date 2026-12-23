
uint FUN_1800211ec(ulonglong param_1,ushort param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  
  if ((param_2 & 0x7fff) < 0x3fff) {
    return 0;
  }
  iVar3 = (int)(short)param_2;
  if (0x401d < (param_2 & 0x7fff)) {
    return iVar3 >> 0xf ^ 0x7fffffff;
  }
  uVar2 = 0;
  if ((0x3eU - iVar3 & 0x40) == 0) {
    uVar2 = (uint)(param_1 >> ((ulonglong)(0x3eU - iVar3 & 0x7f) & 0x3f));
  }
  uVar1 = -uVar2;
  if (-1 < iVar3) {
    uVar1 = uVar2;
  }
  return uVar1;
}

