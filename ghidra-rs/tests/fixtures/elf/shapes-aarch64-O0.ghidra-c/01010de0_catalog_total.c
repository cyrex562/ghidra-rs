
undefined1  [16] catalog_total(void)

{
  undefined1 auVar1 [16];
  int local_c;
  double local_8;
  
  local_8 = 0.0;
  for (local_c = 0; local_c < 3; local_c = local_c + 1) {
    local_8 = local_8 + *(double *)(&DAT_010322e8 + (long)local_c * 0x18) *
                        (double)*(int *)(&DAT_010322e4 + (long)local_c * 0x18);
  }
  auVar1._8_8_ = 0;
  auVar1._0_8_ = local_8;
  return auVar1;
}

