
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 catalog_total(void)

{
  uint in_fpscr;
  double dVar1;
  double dVar2;
  double dVar3;
  
  dVar1 = (double)VectorSignedToFloat(_DAT_000420f4,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(_DAT_0004210c,(byte)(in_fpscr >> 0x16) & 3);
  dVar3 = (double)VectorSignedToFloat(_DAT_00042124,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84(dVar1 * _DAT_000420f8 + 0.0 + dVar2 * _DAT_00042110 + dVar3 * _DAT_00042128,0);
}

