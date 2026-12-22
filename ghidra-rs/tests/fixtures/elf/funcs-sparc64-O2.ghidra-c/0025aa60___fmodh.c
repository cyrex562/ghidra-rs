
/* WARNING: Removing unreachable block (ram,0x0025aa70) */
/* WARNING: Removing unreachable block (ram,0x0025aa8c) */
/* WARNING: Removing unreachable block (ram,0x0025aa60) */
/* WARNING: Removing unreachable block (ram,0x0025aa80) */
/* WARNING: Removing unreachable block (ram,0x0025aa64) */

ulonglong __fmodh(undefined8 param_1,undefined4 param_2,ulonglong param_3)

{
  undefined4 uVar1;
  undefined4 uVar2;
  
  uVar1 = (undefined4)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_2);
  param_3 = param_3 & 0xffffffff;
  uVar2 = uVar1;
  __gnu_h2f_ieee(param_3);
  FUN_0025b040(uVar1,uVar2);
  __gnu_f2h_ieee(uVar2);
  return param_3;
}

