
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

double catalog_total(void)

{
  item *piVar1;
  item *piVar2;
  double dVar3;
  
                    /* Unresolved local var: int i@[???] */
  dVar3 = 0.0;
  piVar1 = catalog;
  do {
    piVar2 = piVar1 + 1;
    dVar3 = dVar3 + (double)piVar1->qty * piVar1->price;
    piVar1 = piVar2;
  } while (piVar2 != (item *)&completed_0);
  return dVar3;
}

