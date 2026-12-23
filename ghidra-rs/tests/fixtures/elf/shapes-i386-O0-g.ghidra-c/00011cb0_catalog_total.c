
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

double catalog_total(void)

{
  int i;
  double sum;
  
  sum = 0.0;
  for (i = 0; i < 3; i = i + 1) {
    sum = (double)catalog[i].qty * catalog[i].price + sum;
  }
  return sum;
}

