
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 catalog_total(void)

{
  uint in_fpscr;
  double dVar1;
  double dVar2;
  double dVar3;
  
  dVar1 = (double)VectorSignedToFloat(DAT_0000211c,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(DAT_00002134,(byte)(in_fpscr >> 0x16) & 3);
  dVar3 = (double)VectorSignedToFloat(DAT_0000214c,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84(dVar1 * DAT_00002120 + 0.0 + dVar2 * _DAT_00002138 + dVar3 * DAT_00002150,0);
}

