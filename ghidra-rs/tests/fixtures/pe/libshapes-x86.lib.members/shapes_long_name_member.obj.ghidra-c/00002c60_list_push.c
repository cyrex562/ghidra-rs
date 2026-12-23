
/* list_push */

void __cdecl list_push(undefined4 param_1,undefined4 param_2)

{
  undefined4 *puVar1;
  
  puVar1 = _malloc(8);
  *puVar1 = param_2;
  puVar1[1] = param_1;
  return;
}

