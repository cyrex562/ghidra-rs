
ushort flags_bump(ushort *param_1)

{
  *param_1 = *param_1 & 0xf | ((*param_1 >> 4) + 1) * 0x10;
  if (4000 < *param_1 >> 4) {
    *(byte *)param_1 = (byte)*param_1 & 0xfe;
  }
  return *param_1 >> 4;
}

