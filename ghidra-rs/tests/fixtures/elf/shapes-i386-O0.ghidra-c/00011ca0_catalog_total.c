
longdouble catalog_total(void)

{
  int local_10;
  double local_c;
  
  local_c = 0.0;
  for (local_10 = 0; local_10 < 3; local_10 = local_10 + 1) {
    local_c = (double)*(int *)(&DAT_00015004 + local_10 * 0x18) *
              *(double *)(&DAT_00015008 + local_10 * 0x18) + local_c;
  }
  return (longdouble)local_c;
}

