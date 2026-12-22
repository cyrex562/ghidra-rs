
void pcache1Shutdown(void)

{
  long lVar1;
  undefined8 *puVar2;
  
  puVar2 = (undefined8 *)&pcache1_g;
  for (lVar1 = 0x12; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar2 = 0;
    puVar2 = puVar2 + 1;
  }
  return;
}

