
uint _flags_bump(uint *param_1)

{
  *param_1 = *param_1 & 0xffff000f | ((*param_1 >> 4 & 0xfff) + 1 & 0xfff) << 4;
  if (4000 < (*param_1 >> 4 & 0xfff)) {
    *param_1 = *param_1 & 0xfffffffe;
  }
  return *param_1 >> 4 & 0xfff;
}

