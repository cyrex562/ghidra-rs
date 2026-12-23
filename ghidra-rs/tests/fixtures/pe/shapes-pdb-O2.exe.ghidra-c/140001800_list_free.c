
void __cdecl list_free(node *param_1)

{
  node *pnVar1;
  
  while (param_1 != (node *)0x0) {
    pnVar1 = param_1->next;
    free(param_1);
    param_1 = pnVar1;
  }
  return;
}

