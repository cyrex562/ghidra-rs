
ushort flags_bump(ushort *param_1)

{
  ushort uVar1;
  
  uVar1 = (*param_1 >> 4) + 1;
  *param_1 = *param_1 & 0xf | uVar1 * 0x10;
  if (4000 < (uVar1 & 0xfff)) {
    *(byte *)param_1 = (byte)*param_1 & 0xfe;
  }
  return uVar1 & 0xfff;
}

