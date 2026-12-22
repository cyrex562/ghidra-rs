
/* WARNING: Removing unreachable block (ram,0x0010173c) */
/* WARNING: Removing unreachable block (ram,0x00101740) */

undefined4 * list_push(undefined8 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  puVar1 = (undefined4 *)0x10;
  FUN_00101740();
  *puVar1 = param_2;
  *(undefined8 *)(puVar1 + 2) = param_1;
  return puVar1;
}

