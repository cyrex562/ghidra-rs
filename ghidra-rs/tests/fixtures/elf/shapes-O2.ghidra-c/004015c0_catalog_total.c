
double catalog_total(void)

{
  undefined *puVar1;
  undefined *puVar2;
  double dVar3;
  
  dVar3 = 0.0;
  puVar1 = &catalog;
  do {
    puVar2 = puVar1 + 0x18;
    dVar3 = dVar3 + (double)*(int *)(puVar1 + 0xc) * *(double *)(puVar1 + 0x10);
    puVar1 = puVar2;
  } while (puVar2 != &completed_0);
  return dVar3;
}

