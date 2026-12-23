
/* WARNING: Unknown calling convention */

node * list_push(node *head,int v)

{
  node *pnVar1;
  
                    /* Unresolved local var: node * n@[???] */
  pnVar1 = malloc(8);
  pnVar1->value = v;
  pnVar1->next = head;
  return pnVar1;
}

