
undefined4 catalog_total(void)

{
  uint in_fpscr;
  double dVar1;
  int local_14;
  double local_10;
  
  local_10 = 0.0;
  for (local_14 = 0; local_14 < 3; local_14 = local_14 + 1) {
    dVar1 = (double)VectorSignedToFloat(*(undefined4 *)(&DAT_000420cc + local_14 * 0x18),
                                        (byte)(in_fpscr >> 0x16) & 3);
    local_10 = local_10 + dVar1 * *(double *)(&DAT_000420d0 + local_14 * 0x18);
  }
  return SUB84(local_10,0);
}

