
____align_8__u8 list_push(undefined4 param_1,undefined4 param_2)

{
  ____align_8__u8 puVar1;
  
  puVar1 = malloc(8);
  *(undefined4 *)puVar1 = param_2;
  *(undefined4 *)(puVar1 + 4) = param_1;
  return puVar1;
}

