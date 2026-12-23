
double catalog_total(void)

{
  return catalog[0].price * (double)catalog[0].qty + 0.0 + catalog[1].price * (double)catalog[1].qty
         + catalog[2].price * (double)catalog[2].qty;
}

