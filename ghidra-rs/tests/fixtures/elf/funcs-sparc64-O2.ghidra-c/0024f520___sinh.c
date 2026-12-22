
/* WARNING: Removing unreachable block (ram,0x0024f53c) */
/* WARNING: Removing unreachable block (ram,0x0024f520) */
/* WARNING: Removing unreachable block (ram,0x0024f530) */
/* WARNING: Removing unreachable block (ram,0x0024f524) */

double __sinh(double __x)

{
  undefined4 in_o0;
  undefined4 uVar1;
  undefined4 uVar2;
  
  __gnu_h2f_ieee(in_o0);
  uVar1 = (undefined4)((ulonglong)__x >> 0x20);
  FUN_002533ac();
  uVar2 = uVar1;
  __gnu_f2h_ieee();
  return (double)CONCAT44(uVar1,uVar2);
}

