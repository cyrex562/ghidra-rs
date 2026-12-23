
/* WARNING: Removing unreachable block (ram,0x00010738) */
/* WARNING: Removing unreachable block (ram,0x0001073c) */

undefined8 list_push(undefined4 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  puVar1 = (undefined4 *)0x8;
  FUN_0001073c();
  *puVar1 = param_2;
  puVar1[1] = param_1;
  return CONCAT44(param_2,puVar1);
}

