
ushort flags_bump(uint *param_1)

{
  *param_1 = ((*param_1 >> 0x10) + 1) * 0x10000 & 0xfff0000 | *param_1 & 0xf000ffff;
  if (4000 < (*(ushort *)param_1 & 0xfff)) {
    *param_1 = *param_1 & 0x7fffffff;
  }
  return *(ushort *)param_1 & 0xfff;
}

