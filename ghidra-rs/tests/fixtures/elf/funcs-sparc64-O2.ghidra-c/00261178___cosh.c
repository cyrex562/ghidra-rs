
/* WARNING: Removing unreachable block (ram,0x00261194) */
/* WARNING: Removing unreachable block (ram,0x00261178) */
/* WARNING: Removing unreachable block (ram,0x00261188) */
/* WARNING: Removing unreachable block (ram,0x0026117c) */

double __cosh(double __x)

{
  undefined4 in_o0;
  undefined4 uVar1;
  undefined4 uVar2;
  
  __gnu_h2f_ieee(in_o0);
  uVar1 = (undefined4)((ulonglong)__x >> 0x20);
  FUN_0026526c();
  uVar2 = uVar1;
  __gnu_f2h_ieee();
  return (double)CONCAT44(uVar1,uVar2);
}

