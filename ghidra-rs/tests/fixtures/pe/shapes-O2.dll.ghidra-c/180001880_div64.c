
ulonglong div64(ulonglong param_1,ulonglong param_2)

{
                    /* 0x1880  9  div64 */
  if (param_2 == 0) {
    return 0;
  }
  if ((param_1 | param_2) >> 0x20 == 0) {
    return (param_1 & 0xffffffff) / (param_2 & 0xffffffff);
  }
  return (longlong)param_1 / (longlong)param_2;
}

