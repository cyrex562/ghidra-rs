
int __fixxfsi(compiler_rt_f80__struct_2_Abi *param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  ushort in_w1;
  
  if ((in_w1 & 0x7fff) < 0x3fff) {
    return 0;
  }
  iVar3 = (int)(short)in_w1;
  if (0x401d < (in_w1 & 0x7fff)) {
    return iVar3 >> 0xf ^ 0x7fffffff;
  }
  iVar2 = 0;
  if ((0x3eU - iVar3 & 0x40) == 0) {
    iVar2 = (int)((ulonglong)param_1 >> ((ulonglong)(0x3eU - iVar3 & 0x7f) & 0x3f));
  }
  iVar1 = -iVar2;
  if (-1 < iVar3) {
    iVar1 = iVar2;
  }
  return iVar1;
}

