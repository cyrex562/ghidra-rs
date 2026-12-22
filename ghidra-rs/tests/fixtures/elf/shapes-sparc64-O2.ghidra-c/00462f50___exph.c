
/* WARNING: Removing unreachable block (ram,0x00462f6c) */
/* WARNING: Removing unreachable block (ram,0x00462f50) */
/* WARNING: Removing unreachable block (ram,0x00462f60) */
/* WARNING: Removing unreachable block (ram,0x00462f54) */

ulonglong __exph(undefined8 param_1,ulonglong param_2)

{
  undefined4 uVar1;
  
  uVar1 = (undefined4)((ulonglong)param_1 >> 0x20);
  param_2 = param_2 & 0xffffffff;
  __gnu_h2f_ieee(param_2);
  FUN_0046382c(uVar1);
  __gnu_f2h_ieee(uVar1);
  return param_2;
}

