
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 catalog_total(void)

{
  uint in_fpscr;
  double dVar1;
  double dVar2;
  double dVar3;
  
                    /* 0x1065  5  catalog_total */
  dVar1 = (double)VectorSignedToFloat(DAT_1003601c,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(DAT_10036034,(byte)(in_fpscr >> 0x16) & 3);
  dVar3 = (double)VectorSignedToFloat(DAT_1003604c,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84(dVar1 * DAT_10036020 + 0.0 + dVar2 * _DAT_10036038 + dVar3 * DAT_10036050,0);
}

