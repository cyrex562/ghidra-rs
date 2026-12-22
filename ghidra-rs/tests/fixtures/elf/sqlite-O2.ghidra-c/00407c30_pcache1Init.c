
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 pcache1Init(void)

{
  long lVar1;
  undefined8 *puVar2;
  
  puVar2 = (undefined8 *)&pcache1_g;
  for (lVar1 = 0x12; lVar1 != 0; lVar1 = lVar1 + -1) {
    *puVar2 = 0;
    puVar2 = puVar2 + 1;
  }
  DAT_004db5b4 = (uint)(DAT_004d9298 == 0);
  if ((DAT_004d9298 == 0) && (DAT_004d92a4 != 0)) {
    DAT_004db5b8 = DAT_004d92a4;
  }
  _DAT_004db570 = 10;
  DAT_004db5b0 = 1;
  return 0;
}

