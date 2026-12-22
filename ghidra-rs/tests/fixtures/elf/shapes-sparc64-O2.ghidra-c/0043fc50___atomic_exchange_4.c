
/* WARNING: Removing unreachable block (ram,0x0043fc50) */
/* WARNING: Removing unreachable block (ram,0x0043fc64) */

undefined4 __atomic_exchange_4(undefined4 *param_1,undefined4 param_2)

{
  undefined4 uVar1;
  
  uVar1 = *param_1;
  *param_1 = param_2;
  return uVar1;
}

