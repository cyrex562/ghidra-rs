
undefined8 char_class(uint param_1)

{
  if (param_1 < 0x3a) {
    if ((1L << ((ulong)param_1 & 0x3f) & 0x3ff000000000000U) != 0) {
      return 3;
    }
    if ((1L << ((ulong)param_1 & 0x3f) & 0x100000600U) != 0) {
      return 2;
    }
  }
  if ((param_1 - 0x61 < 0x15) && ((1 << (ulong)(param_1 - 0x61 & 0x1f) & 0x104111U) != 0)) {
    return 1;
  }
  return 0;
}

