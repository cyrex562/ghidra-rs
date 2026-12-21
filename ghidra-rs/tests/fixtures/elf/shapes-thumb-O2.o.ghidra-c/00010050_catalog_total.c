
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 catalog_total(void)

{
  uint in_fpscr;
  double dVar1;
  double dVar2;
  double dVar3;
  
  dVar1 = (double)VectorSignedToFloat(_DAT_00010a24,(byte)(in_fpscr >> 0x16) & 3);
  dVar3 = (double)VectorSignedToFloat(_DAT_00010a3c,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(_DAT_00010a54,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84(dVar2 * _DAT_00010a58 + dVar3 * _DAT_00010a40 + dVar1 * _DAT_00010a28 + 0.0,0);
}

