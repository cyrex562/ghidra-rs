
node * __cdecl list_push(node *param_1,int param_2)

{
  node *pnVar1;
  
  pnVar1 = (node *)malloc(8);
  pnVar1->value = param_2;
  pnVar1->next = param_1;
  return pnVar1;
}

