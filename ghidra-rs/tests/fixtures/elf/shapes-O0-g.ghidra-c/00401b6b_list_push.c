
node * list_push(node *head,int v)

{
  node *pnVar1;
  int v_local;
  node *head_local;
  node *n;
  
  pnVar1 = malloc(0x10);
  pnVar1->value = v;
  pnVar1->next = head;
  return pnVar1;
}

