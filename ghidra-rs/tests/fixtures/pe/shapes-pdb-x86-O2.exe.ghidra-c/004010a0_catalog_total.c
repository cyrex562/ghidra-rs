
double __cdecl catalog_total(void)

{
  return (double)catalog[2].qty * catalog[2].price +
         (double)catalog[1].qty * catalog[1].price + (double)catalog[0].qty * catalog[0].price + 0.0
  ;
}

