
/* WARNING: Removing unreachable block (ram,0x00241100) */
/* WARNING: Removing unreachable block (ram,0x002410e4) */
/* WARNING: Removing unreachable block (ram,0x002410f4) */
/* WARNING: Removing unreachable block (ram,0x002410e8) */

double __tanh(double __x)

{
  undefined4 in_o0;
  undefined4 uVar1;
  undefined4 uVar2;
  
  __gnu_h2f_ieee(in_o0);
  uVar1 = (undefined4)((ulonglong)__x >> 0x20);
  FUN_00241308();
  uVar2 = uVar1;
  __gnu_f2h_ieee();
  return (double)CONCAT44(uVar1,uVar2);
}

