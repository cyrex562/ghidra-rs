
void list_free(node *n)

{
  node *pnVar1;
  
  while (n != (node *)0x0) {
    pnVar1 = n->next;
    free(n);
    n = pnVar1;
  }
  return;
}

