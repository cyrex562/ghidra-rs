
/* WARNING: Removing unreachable block (ram,0x0023cdb0) */
/* WARNING: Removing unreachable block (ram,0x0023cdc4) */

undefined4 __atomic_exchange_4(undefined4 *param_1,undefined4 param_2)

{
  undefined4 uVar1;
  
  uVar1 = *param_1;
  *param_1 = param_2;
  return uVar1;
}

