
/* WARNING: Removing unreachable block (ram,0x0026d84c) */
/* WARNING: Removing unreachable block (ram,0x0026d868) */
/* WARNING: Removing unreachable block (ram,0x0026d83c) */
/* WARNING: Removing unreachable block (ram,0x0026d85c) */
/* WARNING: Removing unreachable block (ram,0x0026d840) */

ulonglong __divhf3(undefined8 param_1,undefined4 param_2,ulonglong param_3)

{
  undefined4 uVar1;
  undefined4 uVar2;
  
  uVar1 = (undefined4)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_2);
  param_3 = param_3 & 0xffffffff;
  uVar2 = uVar1;
  __gnu_h2f_ieee(param_3);
  FUN_0026d884(uVar1,uVar2);
  __gnu_f2h_ieee(uVar2);
  return param_3;
}

