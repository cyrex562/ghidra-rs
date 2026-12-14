
undefined4 * list_push(undefined8 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  gp = &__global_pointer_;
  puVar1 = (undefined4 *)FUN_ram_01003010(0x10);
  *puVar1 = param_2;
  *(undefined8 *)(puVar1 + 2) = param_1;
  return puVar1;
}

