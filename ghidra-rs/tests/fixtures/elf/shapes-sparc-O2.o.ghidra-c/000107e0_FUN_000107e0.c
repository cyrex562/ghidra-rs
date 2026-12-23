
/* WARNING: Removing unreachable block (ram,0x000107e0) */

undefined8 FUN_000107e0(void)

{
  int iVar1;
  uint unaff_i0;
  int unaff_i1;
  uint unaff_i2;
  
  while( true ) {
    iVar1 = unaff_i0 - 1;
    FUN_000107e0(iVar1);
    unaff_i0 = unaff_i0 - 2;
    unaff_i1 = iVar1 + unaff_i1;
    if (unaff_i2 < 4) break;
    unaff_i2 = unaff_i0;
  }
  return CONCAT44(unaff_i1,unaff_i0 + unaff_i1);
}

