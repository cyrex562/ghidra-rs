
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 catalog_total(void)

{
  uint in_fpscr;
  double dVar1;
  double dVar2;
  double dVar3;
  
  dVar1 = (double)VectorSignedToFloat(_DAT_00010d8c,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(_DAT_00010da4,(byte)(in_fpscr >> 0x16) & 3);
  dVar3 = (double)VectorSignedToFloat(_DAT_00010dbc,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84(dVar1 * _DAT_00010d90 + 0.0 + dVar2 * _DAT_00010da8 + dVar3 * _DAT_00010dc0,0);
}

