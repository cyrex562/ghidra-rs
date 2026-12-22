
/* WARNING: Removing unreachable block (ram,0x00481b3c) */
/* WARNING: Removing unreachable block (ram,0x00481b40) */

undefined4 * list_push(undefined8 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  puVar1 = malloc(0x10);
  *puVar1 = param_2;
  *(undefined8 *)(puVar1 + 2) = param_1;
  return puVar1;
}

