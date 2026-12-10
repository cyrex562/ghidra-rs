
undefined * day_name(uint param_1)

{
  if (param_1 < 8) {
    return &DAT_01000640 + *(int *)(&DAT_01000640 + (ulong)param_1 * 4);
  }
  return &DAT_0100073a;
}

