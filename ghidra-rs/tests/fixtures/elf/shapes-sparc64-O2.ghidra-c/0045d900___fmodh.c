
/* WARNING: Removing unreachable block (ram,0x0045d910) */
/* WARNING: Removing unreachable block (ram,0x0045d92c) */
/* WARNING: Removing unreachable block (ram,0x0045d900) */
/* WARNING: Removing unreachable block (ram,0x0045d920) */
/* WARNING: Removing unreachable block (ram,0x0045d904) */

ulonglong __fmodh(undefined8 param_1,undefined4 param_2,ulonglong param_3)

{
  undefined4 uVar1;
  undefined4 uVar2;
  
  uVar1 = (undefined4)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_2);
  param_3 = param_3 & 0xffffffff;
  uVar2 = uVar1;
  __gnu_h2f_ieee(param_3);
  FUN_0045dee0(uVar1,uVar2);
  __gnu_f2h_ieee(uVar2);
  return param_3;
}

