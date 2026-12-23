
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

double catalog_total(void)

{
  int local_c;
  double local_8;
  
                    /* Unresolved local var: double sum@[???] */
  local_8 = 0.0;
                    /* Unresolved local var: int i@[???] */
  for (local_c = 0; local_c < 3; local_c = local_c + 1) {
    local_8 = local_8 + catalog[local_c].price * (double)catalog[local_c].qty;
  }
  return local_8;
}

