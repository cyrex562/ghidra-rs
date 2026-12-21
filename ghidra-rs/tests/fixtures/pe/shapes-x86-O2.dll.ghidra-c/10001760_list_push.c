
void __cdecl list_push(undefined4 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
                    /* 0x1760  20  list_push */
  puVar1 = malloc(8);
  *puVar1 = param_2;
  puVar1[1] = param_1;
  return;
}

