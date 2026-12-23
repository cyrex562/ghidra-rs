
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 FUN_00401064(void)

{
  uint in_fpscr;
  double dVar1;
  double dVar2;
  double dVar3;
  
  dVar1 = (double)VectorSignedToFloat(DAT_0043701c,(byte)(in_fpscr >> 0x16) & 3);
  dVar2 = (double)VectorSignedToFloat(DAT_00437034,(byte)(in_fpscr >> 0x16) & 3);
  dVar3 = (double)VectorSignedToFloat(DAT_0043704c,(byte)(in_fpscr >> 0x16) & 3);
  return SUB84(dVar1 * DAT_00437020 + 0.0 + dVar2 * _DAT_00437038 + dVar3 * DAT_00437050,0);
}

