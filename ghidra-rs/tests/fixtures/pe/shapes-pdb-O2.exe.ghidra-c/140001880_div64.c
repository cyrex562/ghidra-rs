
long64 __cdecl div64(long64 param_1,long64 param_2)

{
  if (param_2 == 0) {
    return 0;
  }
  if ((ulonglong)(param_1 | param_2) >> 0x20 == 0) {
    return (param_1 & 0xffffffffU) / (param_2 & 0xffffffffU);
  }
  return param_1 / param_2;
}

