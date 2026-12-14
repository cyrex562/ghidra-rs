
double catalog_total(void)

{
  int local_14;
  double local_10;
  
  local_10 = 0.0;
  for (local_14 = 0; local_14 < 3; local_14 = local_14 + 1) {
    local_10 = (double)*(int *)(&DAT_0009bb3c + local_14 * 0x18) *
               *(double *)(&DAT_0009bb40 + local_14 * 0x18) + local_10;
  }
  return local_10;
}

