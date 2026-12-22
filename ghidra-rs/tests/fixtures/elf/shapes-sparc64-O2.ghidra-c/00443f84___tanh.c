
/* WARNING: Removing unreachable block (ram,0x00443fa0) */
/* WARNING: Removing unreachable block (ram,0x00443f84) */
/* WARNING: Removing unreachable block (ram,0x00443f94) */
/* WARNING: Removing unreachable block (ram,0x00443f88) */

double __tanh(double __x)

{
  undefined4 in_o0;
  undefined4 uVar1;
  undefined4 uVar2;
  
  __gnu_h2f_ieee(in_o0);
  uVar1 = (undefined4)((ulonglong)__x >> 0x20);
  FUN_004441a8();
  uVar2 = uVar1;
  __gnu_f2h_ieee();
  return (double)CONCAT44(uVar1,uVar2);
}

