
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

double catalog_total(void)

{
                    /* Unresolved local var: double sum@[???]
                       Unresolved local var: int i@[???] */
  return catalog[0].price * (double)catalog[0].qty + 0.0 + catalog[1].price * (double)catalog[1].qty
         + catalog[2].price * (double)catalog[2].qty;
}

