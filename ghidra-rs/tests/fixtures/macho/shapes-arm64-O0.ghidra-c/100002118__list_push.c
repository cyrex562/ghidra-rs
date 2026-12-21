
undefined4 * _list_push(undefined8 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  puVar1 = _malloc(0x10);
  *puVar1 = param_2;
  *(undefined8 *)(puVar1 + 2) = param_1;
  return puVar1;
}

