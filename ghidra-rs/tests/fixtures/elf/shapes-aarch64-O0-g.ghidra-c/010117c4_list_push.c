
node * list_push(node *head,int v)

{
  node *pnVar1;
  
                    /* Unresolved local var: node * n@[DW_OP_breg31(sp): +8] */
  pnVar1 = malloc(0x10);
  pnVar1->value = v;
  pnVar1->next = head;
  return pnVar1;
}

