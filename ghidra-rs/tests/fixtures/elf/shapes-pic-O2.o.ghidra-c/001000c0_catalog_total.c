
double catalog_total(void)

{
  char *pcVar1;
  char *pcVar2;
  double dVar3;
  
  dVar3 = 0.0;
  pcVar1 = &catalog;
  do {
    pcVar2 = pcVar1 + 0x18;
    dVar3 = dVar3 + (double)*(int *)(pcVar1 + 0xc) * *(double *)(pcVar1 + 0x10);
    pcVar1 = pcVar2;
  } while (pcVar2 != "%s=%d\n");
  return dVar3;
}

