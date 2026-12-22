
/* WARNING: Removing unreachable block (ram,0x001017cc) */

longlong FUN_001017cc(void)

{
  longlong lVar1;
  int unaff_i0;
  longlong unaff_i1;
  uint unaff_i2;
  
  while( true ) {
    lVar1 = (longlong)unaff_i0;
    FUN_001017cc(lVar1);
    unaff_i1 = lVar1 + unaff_i1;
    if (unaff_i2 < 4) break;
    unaff_i0 = unaff_i2 - 3;
    unaff_i2 = unaff_i2 - 2;
  }
  return (longlong)(int)((unaff_i2 - 2) + (int)unaff_i1);
}

