
undefined4 * list_push(undefined4 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  puVar1 = malloc(8);
  *puVar1 = param_2;
  puVar1[1] = param_1;
  return puVar1;
}

