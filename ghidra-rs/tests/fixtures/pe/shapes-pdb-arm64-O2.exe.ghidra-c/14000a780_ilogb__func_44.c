
int ilogb__func_44(longdouble *param_1)

{
  ulonglong in_x1;
  int iVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar3 = (ushort)(in_x1 >> 0x30) & 0x7fff;
  uVar2 = in_x1 & 0x7fffffffffffffff;
  if (uVar3 == 0x7fff) {
    iVar1 = -0x80000000;
    if (0x8000ffffffffffff < ~uVar2 ||
        CARRY8(~uVar2 + 0x7fff000000000000,(ulonglong)(param_1 == (longdouble *)0x0))) {
      iVar1 = 0x7fffffff;
    }
    return iVar1;
  }
  if ((in_x1 & 0x7fff000000000000) != 0) {
    return uVar3 - 0x3fff;
  }
  if (param_1 == (longdouble *)0x0 && uVar2 == 0) {
    return -0x80000000;
  }
  iVar1 = (int)LZCOUNT(uVar2);
  if (uVar2 == 0) {
    iVar1 = (int)LZCOUNT(param_1) + 0x40;
  }
  return -0x3fef - iVar1;
}

