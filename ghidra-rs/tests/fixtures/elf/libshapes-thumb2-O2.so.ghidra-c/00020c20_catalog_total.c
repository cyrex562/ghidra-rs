
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 catalog_total(void)

{
  uint in_fpscr;
  double dVar1;
  double dVar2;
  double dVar3;
  
  dVar1 = (double)VectorSignedToFloat(_DAT_00041d94,(byte)(in_fpscr >> 0x16) & 3);
  dVar3 = (double)VectorSignedToFloat(_DAT_00041dac,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(_DAT_00041dc4,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84(dVar2 * _DAT_00041dc8 + dVar3 * _DAT_00041db0 + dVar1 * _DAT_00041d98 + 0.0,0);
}

