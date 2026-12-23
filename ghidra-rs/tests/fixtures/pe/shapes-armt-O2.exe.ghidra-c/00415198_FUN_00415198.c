
undefined4 FUN_00415198(void)

{
  bool bVar1;
  double in_d0;
  double in_d1;
  
  if (!NAN(in_d0)) {
    if (NAN(in_d1)) {
      in_d1 = in_d0;
    }
    else {
      if ((int)((uint)((ulonglong)in_d1 >> 0x20) ^ (uint)((ulonglong)in_d0 >> 0x20)) < 0) {
        bVar1 = (longlong)in_d0 < 0;
      }
      else {
        bVar1 = in_d0 < in_d1;
      }
      if (bVar1) {
        in_d1 = in_d0;
      }
    }
  }
  return SUB84(in_d1,0);
}

